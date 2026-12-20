using System.Globalization;
using Microsoft.AspNetCore.Http.Features;
using Npgsql;

namespace server;

public static class Files
{
    private const string UPLOAD_PREFIX = ".kursach-upload-";

    private static readonly Lock upload_lock = new Lock();

    private class FileEntry
    {
        public required string Path { get; init; }
        public long Size { get; init; }
    }

    public static void Map(WebApplication app, NpgsqlDataSource database)
    {
        string data_directory = Path.GetFullPath(app.Configuration["DataDirectory"] ?? "data", app.Environment.ContentRootPath);
        app.MapGet("/files", (HttpContext context, CancellationToken token) => ListFiles(database, data_directory, context, token));
        app.MapPost("/files", (HttpContext context, CancellationToken token) => UploadFile(database, data_directory, context, token));
        app.MapGet("/files/download", (HttpContext context, CancellationToken token) => WithUserFile(database, data_directory, context, token, DownloadFile));
        app.MapDelete("/files", (HttpContext context, CancellationToken token) => WithUserFile(database, data_directory, context, token, DeleteFile));
    }

    private static async Task<IResult> ListFiles(NpgsqlDataSource database, string data_directory, HttpContext context, CancellationToken token)
    {
        context.Response.Headers.CacheControl = "no-store";
        long? user_id = await Sessions.GetUserId(database, context.Request, token);
        if (user_id == null)
        {
            context.Response.Headers.WWWAuthenticate = "Bearer";
            return Results.Unauthorized();
        }

        string user_path = UserDirectory(data_directory, user_id.Value);
        DirectoryInfo directory = new DirectoryInfo(user_path);
        List<FileEntry> files = [];
        if (!directory.Exists || directory.Attributes.HasFlag(FileAttributes.ReparsePoint)) return Results.Ok(files);

        EnumerationOptions options = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = false
        };
        foreach (FileInfo file in directory.EnumerateFiles("*", options))
        {
            token.ThrowIfCancellationRequested();
            if (IsPendingUpload(file.Name)) continue;
            string path = Path.GetRelativePath(user_path, file.FullName).Replace(Path.DirectorySeparatorChar, '/');
            files.Add(new FileEntry { Path = "/" + path, Size = file.Length });
        }
        files.Sort((a, b) => string.CompareOrdinal(a.Path, b.Path));
        return Results.Ok(files);
    }

    private static string UserDirectory(string data_directory, long user_id) =>
        Path.Combine(data_directory, user_id.ToString(CultureInfo.InvariantCulture));

    private static bool IsPendingUpload(string name) =>
        name.StartsWith(UPLOAD_PREFIX, StringComparison.OrdinalIgnoreCase)
        && Guid.TryParseExact(name.AsSpan(UPLOAD_PREFIX.Length), "N", out _);

    private static bool IsValidName(string name)
    {
        if (name.Length == 0 || name is "." or ".." || IsPendingUpload(name)) return false;
        if (OperatingSystem.IsWindows() && (name.EndsWith('.') || name.EndsWith(' '))) return false;
        return !name.Contains('\\') && name.IndexOfAny(Path.GetInvalidFileNameChars()) == -1;
    }

    private static IResult? GetPathParts(HttpRequest request, out string[] parts)
    {
        parts = [];
        var paths = request.Query["path"];
        if (paths.Count != 1 || paths[0] is not string path || !path.StartsWith('/'))
            return Results.BadRequest("expected an absolute file path");
        parts = path[1..].Split('/');
        if (!parts.All(IsValidName)) return Results.BadRequest("invalid file path");
        return null;
    }

    private static bool EnsureDirectory(string path)
    {
        try
        {
            DirectoryInfo directory = Directory.CreateDirectory(path);
            return !directory.Attributes.HasFlag(FileAttributes.ReparsePoint);
        }
        catch (IOException) when (Path.Exists(path))
        {
            return false;
        }
    }

    private static async Task<IResult> UploadFile(NpgsqlDataSource database, string data_directory, HttpContext context, CancellationToken token)
    {
        long? user_id = await Sessions.GetUserId(database, context.Request, token);
        if (user_id == null)
        {
            context.Response.Headers.WWWAuthenticate = "Bearer";
            return Results.Unauthorized();
        }

        IResult? error = GetPathParts(context.Request, out string[] parts);
        if (error != null) return error;

        try
        {
            string directory = UserDirectory(data_directory, user_id.Value);
            if (!EnsureDirectory(directory)) return Results.Conflict("directory is unavailable");
            lock (upload_lock)
            {
                string path = directory;
                for (int i = 0; i < parts.Length; i++)
                {
                    path = Path.Combine(path, parts[i]);
                    if (!Path.Exists(path)) break;
                    if (i == parts.Length - 1 || !Directory.Exists(path)
                        || File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
                        return Results.Conflict("path already exists");
                }
            }

            var limit = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (limit is { IsReadOnly: false }) limit.MaxRequestBodySize = null;
            return await SaveFile(context.Request.Body, directory, parts, token);
        }
        catch (PathTooLongException)
        {
            return Results.BadRequest("file path is too long");
        }
    }

    private static async Task<IResult> SaveFile(Stream input, string directory, string[] parts, CancellationToken token)
    {
        string temporary = Path.Combine(directory, UPLOAD_PREFIX + Guid.NewGuid().ToString("N"));
        FileStream output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, useAsync: true);
        try
        {
            await using (output)
            {
                await input.CopyToAsync(output, 65536, token);
            }
            lock (upload_lock)
            {
                return FinishUpload(temporary, directory, parts, token);
            }
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private static IResult FinishUpload(string temporary, string directory, string[] parts, CancellationToken token)
    {
        List<string> created = [];
        try
        {
            token.ThrowIfCancellationRequested();
            for (int i = 0; i < parts.Length - 1; i++)
            {
                directory = Path.Combine(directory, parts[i]);
                bool existed = Directory.Exists(directory);
                if (!EnsureDirectory(directory)) return Results.Conflict("directory is unavailable");
                if (!existed) created.Add(directory);
            }

            string destination = Path.Combine(directory, parts[^1]);
            token.ThrowIfCancellationRequested();
            try
            {
                File.Move(temporary, destination, overwrite: false);
            }
            catch (IOException) when (Path.Exists(destination))
            {
                return Results.Conflict("file already exists");
            }
            created.Clear();
            return Results.StatusCode(StatusCodes.Status201Created);
        }
        finally
        {
            for (int i = created.Count - 1; i >= 0; i--)
            {
                try
                {
                    Directory.Delete(created[i], recursive: false);
                }
                catch (IOException) { break; }
                catch (UnauthorizedAccessException) { break; }
            }
        }
    }

    private static IResult DownloadFile(FileInfo file)
    {
        FileStream input = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 65536, useAsync: true);
        return Results.File(input, "application/octet-stream", file.Name);
    }

    private static IResult DeleteFile(FileInfo file)
    {
        file.Delete();
        return Results.NoContent();
    }

    private static async Task<IResult> WithUserFile(NpgsqlDataSource database, string data_directory, HttpContext context, CancellationToken token, Func<FileInfo, IResult> action)
    {
        context.Response.Headers.CacheControl = "no-store";
        long? user_id = await Sessions.GetUserId(database, context.Request, token);
        if (user_id == null)
        {
            context.Response.Headers.WWWAuthenticate = "Bearer";
            return Results.Unauthorized();
        }

        IResult? error = GetPathParts(context.Request, out string[] parts);
        if (error != null) return error;

        try
        {
            string source = UserDirectory(data_directory, user_id.Value);
            foreach (string part in parts)
            {
                DirectoryInfo directory = new DirectoryInfo(source);
                if (!directory.Exists || directory.Attributes.HasFlag(FileAttributes.ReparsePoint)) return Results.NotFound();
                source = Path.Combine(source, part);
            }

            FileInfo file = new FileInfo(source);
            if (!file.Exists || file.Attributes.HasFlag(FileAttributes.ReparsePoint)) return Results.NotFound();
            return action(file);
        }
        catch (FileNotFoundException)
        {
            return Results.NotFound();
        }
        catch (DirectoryNotFoundException)
        {
            return Results.NotFound();
        }
        catch (PathTooLongException)
        {
            return Results.BadRequest("file path is too long");
        }
    }
}
