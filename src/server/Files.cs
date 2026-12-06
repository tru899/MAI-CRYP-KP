using System.Globalization;
using Npgsql;

namespace server;

public static class Files
{
    private class FileEntry
    {
        public required string Path { get; init; }
        public long Size { get; init; }
    }

    public static void Map(WebApplication app, NpgsqlDataSource database)
    {
        string data_directory = Path.GetFullPath(app.Configuration["DataDirectory"] ?? "data", app.Environment.ContentRootPath);
        app.MapGet("/files", (HttpContext context, CancellationToken token) => ListFiles(database, data_directory, context, token));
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

        string user_path = Path.Combine(data_directory, user_id.Value.ToString(CultureInfo.InvariantCulture));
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
            string path = Path.GetRelativePath(user_path, file.FullName).Replace(Path.DirectorySeparatorChar, '/');
            files.Add(new FileEntry { Path = "/" + path, Size = file.Length });
        }
        files.Sort((a, b) => string.CompareOrdinal(a.Path, b.Path));
        return Results.Ok(files);
    }
}
