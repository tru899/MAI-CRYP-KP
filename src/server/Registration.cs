using System.Security.Cryptography;
using Npgsql;

namespace server;

public class Credentials
{
    private const int MAX_LOGIN_LENGTH = 256;
    public string? Login { get; init; }
    public string? Password { get; init; }

    internal static bool IsValidLogin(string login) =>
        !string.IsNullOrWhiteSpace(login) && login.Length <= MAX_LOGIN_LENGTH && !login.Contains('\0');
}

internal static class Passwords
{
    public const int ITERATIONS = 600000;
    public const int SALT_SIZE = 16;
    public const int HASH_SIZE = 32;

    public static byte[] Hash(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, HASH_SIZE);
}

public static class Registration
{
    public static async Task Map(WebApplication app, NpgsqlDataSource database)
    {
        await using NpgsqlCommand command = database.CreateCommand("""
            CREATE TABLE IF NOT EXISTS users (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                login text COLLATE "C" NOT NULL UNIQUE,
                password_salt bytea NOT NULL,
                password_hash bytea NOT NULL,
                iterations integer NOT NULL
            )
            """);
        await command.ExecuteNonQueryAsync();

        app.MapPost("/register", (Credentials request, CancellationToken token) => Register(database, request, token));
    }

    private static async Task<IResult> Register(NpgsqlDataSource database, Credentials request, CancellationToken token)
    {
        string login = request.Login ?? "";
        if (!Credentials.IsValidLogin(login)) return Results.BadRequest("invalid login");
        if (string.IsNullOrWhiteSpace(request.Password)) return Results.BadRequest("password is empty");

        byte[] salt = RandomNumberGenerator.GetBytes(Passwords.SALT_SIZE);
        byte[] hash = Passwords.Hash(request.Password, salt, Passwords.ITERATIONS);

        await using NpgsqlCommand command = database.CreateCommand("""
            INSERT INTO users (login, password_salt, password_hash, iterations)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (login) DO NOTHING
            """);
        command.Parameters.AddWithValue(login);
        command.Parameters.AddWithValue(salt);
        command.Parameters.AddWithValue(hash);
        command.Parameters.AddWithValue(Passwords.ITERATIONS);
        int rows = await command.ExecuteNonQueryAsync(token);

        if (rows == 0) return Results.Conflict("login already exists");
        return Results.StatusCode(StatusCodes.Status201Created);
    }
}
