using Npgsql;
using server;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
string? connection_string = builder.Configuration.GetConnectionString("Postgres");
if (string.IsNullOrWhiteSpace(connection_string))
{
    throw new InvalidOperationException("set ConnectionStrings__Postgres to the PostgreSQL connection string");
}

await using NpgsqlDataSource database = NpgsqlDataSource.Create(connection_string);
await using WebApplication app = builder.Build();
await Registration.Map(app, database);
await Sessions.Map(app, database);
Files.Map(app, database);
await app.RunAsync();
