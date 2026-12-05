using System.Security.Cryptography;
using Npgsql;

namespace server;

public class RegisterRequest
{
    public string? Login { get; init; }
    public string? Password { get; init; }
}

public static class Registration
{
    private const int MAX_LOGIN_LENGTH = 256;
    private const int ITERATIONS = 600000;
    private const int SALT_SIZE = 16;
    private const int HASH_SIZE = 32;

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

        app.MapPost("/register", (RegisterRequest request, CancellationToken token) => Register(database, request, token));
    }

    private static async Task<IResult> Register(NpgsqlDataSource database, RegisterRequest request, CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(request.Login) || request.Login.Length > MAX_LOGIN_LENGTH || request.Login.Contains('\0'))
            return Results.BadRequest("invalid login");
        if (string.IsNullOrWhiteSpace(request.Password)) return Results.BadRequest("password is empty");

        byte[] salt = RandomNumberGenerator.GetBytes(SALT_SIZE);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(request.Password, salt, ITERATIONS, HashAlgorithmName.SHA256, HASH_SIZE);

        await using NpgsqlCommand command = database.CreateCommand("""
            INSERT INTO users (login, password_salt, password_hash, iterations)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (login) DO NOTHING
            """);
        command.Parameters.AddWithValue(request.Login);
        command.Parameters.AddWithValue(salt);
        command.Parameters.AddWithValue(hash);
        command.Parameters.AddWithValue(ITERATIONS);
        int rows = await command.ExecuteNonQueryAsync(token);

        if (rows == 0) return Results.Conflict("login already exists");
        return Results.StatusCode(StatusCodes.Status201Created);
    }
}
