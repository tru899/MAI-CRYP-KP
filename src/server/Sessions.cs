using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Npgsql;

namespace server;

public static class Sessions
{
    private const int TOKEN_SIZE = 32;

    public static async Task Map(WebApplication app, NpgsqlDataSource database)
    {
        await using NpgsqlCommand command = database.CreateCommand("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash bytea PRIMARY KEY,
                user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at timestamptz NOT NULL
            )
            """);
        await command.ExecuteNonQueryAsync();

        app.MapPost("/login", (Credentials request, HttpResponse response, CancellationToken token) =>
            Login(database, request, response, token));
        app.MapGet("/session", (HttpContext context, CancellationToken token) =>
            GetSession(database, context, token));
    }

    private static async Task<IResult> Login(NpgsqlDataSource database, Credentials request, HttpResponse response, CancellationToken token)
    {
        string login = request.Login ?? "";
        if (!Credentials.IsValidLogin(login) || string.IsNullOrWhiteSpace(request.Password)) return Results.Unauthorized();

        long? user_id = null;
        int iterations = Passwords.ITERATIONS;
        byte[] salt = new byte[Passwords.SALT_SIZE];
        byte[] saved_hash = new byte[Passwords.HASH_SIZE];
        await using (NpgsqlCommand query = database.CreateCommand("""
            SELECT id, password_salt, password_hash, iterations FROM users WHERE login = $1
            """))
        {
            query.Parameters.AddWithValue(login);
            await using NpgsqlDataReader reader = await query.ExecuteReaderAsync(token);
            if (await reader.ReadAsync(token))
            {
                user_id = reader.GetInt64(0);
                salt = reader.GetFieldValue<byte[]>(1);
                saved_hash = reader.GetFieldValue<byte[]>(2);
                iterations = reader.GetInt32(3);
            }
        }

        byte[] hash = Passwords.Hash(request.Password, salt, iterations);
        if (!CryptographicOperations.FixedTimeEquals(hash, saved_hash) || user_id == null) return Results.Unauthorized();

        string session_token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(TOKEN_SIZE));
        await using NpgsqlCommand insert = database.CreateCommand("""
            INSERT INTO sessions (token_hash, user_id, expires_at)
            VALUES ($1, $2, CURRENT_TIMESTAMP + INTERVAL '24 hours')
            """);
        insert.Parameters.AddWithValue(HashToken(session_token));
        insert.Parameters.AddWithValue(user_id.Value);
        await insert.ExecuteNonQueryAsync(token);

        response.Headers.CacheControl = "no-store";
        return Results.Ok(new { token = session_token });
    }

    internal static async Task<long?> GetUserId(NpgsqlDataSource database, HttpRequest request, CancellationToken token)
    {
        var values = request.Headers.Authorization;
        if (values.Count != 1 || !AuthenticationHeaderValue.TryParse(values[0], out var header)) return null;
        if (!header.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase)) return null;
        string? session_token = header.Parameter;
        if (session_token == null || session_token.Length != TOKEN_SIZE * 2) return null;

        await using NpgsqlCommand command = database.CreateCommand("""
            SELECT user_id FROM sessions WHERE token_hash = $1 AND expires_at > CURRENT_TIMESTAMP
            """);
        command.Parameters.AddWithValue(HashToken(session_token));
        object? result = await command.ExecuteScalarAsync(token);
        return result is long user_id ? user_id : null;
    }

    private static async Task<IResult> GetSession(NpgsqlDataSource database, HttpContext context, CancellationToken token)
    {
        long? user_id = await GetUserId(database, context.Request, token);
        context.Response.Headers.CacheControl = "no-store";
        if (user_id == null)
        {
            context.Response.Headers.WWWAuthenticate = "Bearer";
            return Results.Unauthorized();
        }
        return Results.Ok(new { user_id });
    }

    private static byte[] HashToken(string session_token) => SHA256.HashData(Encoding.UTF8.GetBytes(session_token));
}
