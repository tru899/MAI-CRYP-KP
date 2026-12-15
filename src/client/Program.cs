using System.Net;
using System.Text;
using System.Text.Json;
using client;
using crypto_context;

const string DEFAULT_ADDRESS = "http://127.0.0.1:5050";
string address = args.Length == 0 ? DEFAULT_ADDRESS : args[0];
if (args.Length > 1 || !Uri.TryCreate(address, UriKind.Absolute, out Uri? server_address)
    || server_address.Scheme is not ("http" or "https")
    || server_address.UserInfo.Length != 0 || server_address.Query.Length != 0 || server_address.Fragment.Length != 0)
{
    Console.Error.WriteLine("Укажи адрес сервера в формате http://127.0.0.1:5050");
    return 1;
}

using HttpClient http = new HttpClient(new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    ConnectTimeout = TimeSpan.FromSeconds(15)
})
{
    BaseAddress = new Uri(server_address.AbsoluteUri.TrimEnd('/') + "/"),
    Timeout = Timeout.InfiniteTimeSpan
};
ApiClient api = new ApiClient(http);

while (true)
{
    Console.WriteLine();
    Console.WriteLine("1. Регистрация");
    Console.WriteLine("2. Вход");
    Console.WriteLine("3. Список файлов");
    Console.WriteLine("4. Загрузить файл");
    Console.WriteLine("5. Скачать файл");
    Console.WriteLine("6. Удалить файл");
    Console.WriteLine("0. Выход");
    Console.Write("> ");

    string? command = Console.ReadLine()?.Trim();
    if (command is null or "0") return 0;

    try
    {
        if (command is "1" or "2")
        {
            Console.Write("Логин > ");
            string? login = Console.ReadLine()?.Trim();
            if (login == null) return 0;
            if (login.Length == 0 || login.Length > 256 || login.Contains('\0'))
            {
                Console.WriteLine("Введи логин длиной от 1 до 256 символов");
                continue;
            }

            Console.Write("Пароль > ");
            string? password = ReadPassword();
            if (password == null) return 0;
            if (string.IsNullOrWhiteSpace(password))
            {
                Console.WriteLine("Введи пароль");
                continue;
            }

            if (command == "1")
            {
                bool registered = await api.Register(login, password);
                Console.WriteLine(registered ? "Пользователь зарегистрирован. Теперь войди через пункт 2." : "Этот логин уже занят");
            }
            else
            {
                bool signed_in = await api.Login(login, password);
                Console.WriteLine(signed_in ? "Вход выполнен" : "Неверный логин или пароль");
            }
        }
        else if (command == "3")
        {
            ShowFiles(await api.GetFiles());
        }
        else if (command == "4")
        {
            await UploadFile(api);
        }
        else if (command == "5")
        {
            await DownloadFile(api);
        }
        else if (command == "6")
        {
            await DeleteFile(api);
        }
        else
        {
            Console.WriteLine("Выбери пункт из меню");
        }
    }
    catch (HttpRequestException ex)
    {
        if (ex.StatusCode is { } status)
            Console.WriteLine($"Ошибка запроса. Сервер вернул HTTP {(int)status}.");
        else
            Console.WriteLine("Не удалось связаться с сервером. Проверь адрес и запуск сервера.");
    }
    catch (TaskCanceledException)
    {
        Console.WriteLine("Сервер не ответил вовремя. Попробуй ещё раз.");
    }
    catch (JsonException)
    {
        Console.WriteLine("Сервер вернул ответ в неверном формате");
    }
    catch (InvalidDataException ex)
    {
        Console.WriteLine(ex.Message);
    }
    catch (IOException ex)
    {
        Console.WriteLine($"Ошибка работы с файлом — {ex.Message}");
    }
    catch (UnauthorizedAccessException)
    {
        Console.WriteLine("Нет доступа к локальному файлу или временной папке");
    }
}

static string? ReadPassword()
{
    if (Console.IsInputRedirected) return Console.ReadLine();

    StringBuilder password = new StringBuilder();
    while (true)
    {
        ConsoleKeyInfo key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
        {
            Console.WriteLine();
            return password.ToString();
        }

        if (key.Key == ConsoleKey.Backspace)
        {
            if (password.Length > 0) password.Length--;
        }
        else if (!char.IsControl(key.KeyChar))
        {
            password.Append(key.KeyChar);
        }
    }
}

static void ShowFiles(FileEntry[]? files)
{
    if (files == null)
    {
        Console.WriteLine("Войди через пункт 2, чтобы увидеть свои файлы");
        return;
    }

    if (files.Length == 0)
    {
        Console.WriteLine("Файлов пока нет");
        return;
    }

    foreach (FileEntry file in files)
    {
        string path = string.Concat(file.Path.Select(c => char.IsControl(c) ? '?' : c));
        Console.WriteLine($"{path}  {file.Size} байт");
    }
}

static async Task UploadFile(ApiClient api)
{
    if (!api.IsSignedIn)
    {
        Console.WriteLine("Войди через пункт 2, чтобы загрузить файл");
        return;
    }

    Console.Write("Локальный путь к файлу > ");
    string? input_path = Console.ReadLine();
    if (input_path == null) return;
    if (!File.Exists(input_path))
    {
        Console.WriteLine("Локальный файл не найден");
        return;
    }

    string default_path = "/" + Path.GetFileName(input_path) + ".kp23";
    Console.Write($"Путь на сервере [{default_path}] > ");
    string? server_path = Console.ReadLine();
    if (server_path == null) return;
    if (string.IsNullOrWhiteSpace(server_path)) server_path = default_path;
    if (!server_path.StartsWith('/') || server_path.EndsWith('/'))
    {
        Console.WriteLine("Путь на сервере должен начинаться с / и заканчиваться именем файла");
        return;
    }

    CipherAlgorithm? algorithm = ReadChoice<CipherAlgorithm>("Алгоритм");
    if (algorithm == null) return;
    EncryptionMode? mode = ReadChoice<EncryptionMode>("Режим");
    if (mode == null) return;

    PaddingMode padding = PaddingMode.ZEROS;
    if (FileEncryption.NeedsPadding(mode.Value))
    {
        PaddingMode? choice = ReadChoice<PaddingMode>("Набивка");
        if (choice == null) return;
        padding = choice.Value;
    }
    else
    {
        Console.WriteLine("Этот режим работает без набивки");
    }

    Console.Write("Пароль файла > ");
    string? password = ReadPassword();
    if (password == null) return;
    if (string.IsNullOrWhiteSpace(password))
    {
        Console.WriteLine("Пароль файла не должен быть пустым");
        return;
    }

    Console.Write("Повтори пароль файла > ");
    string? confirmation = ReadPassword();
    if (confirmation == null) return;
    if (password != confirmation)
    {
        Console.WriteLine("Пароли файла не совпадают");
        return;
    }

    using FileStream input = File.OpenRead(input_path);
    using FileStream encrypted = CreateTemporaryEncryptedFile();

    Console.WriteLine("Шифрую файл");
    await FileEncryption.Encrypt(input, encrypted, algorithm.Value, mode.Value, padding, password);
    long size = encrypted.Length;
    encrypted.Position = 0;

    Console.WriteLine("Отправляю зашифрованный файл");
    HttpStatusCode status = await api.UploadFile(server_path, encrypted);
    if (status == HttpStatusCode.Created)
        Console.WriteLine($"Файл загружен — {server_path}  {size} байт");
    else if (status == HttpStatusCode.Unauthorized)
        Console.WriteLine("Сессия истекла. Войди через пункт 2 и повтори загрузку.");
    else if (status == HttpStatusCode.BadRequest)
        Console.WriteLine("Сервер отклонил путь файла");
    else if (status == HttpStatusCode.Conflict)
        Console.WriteLine("Путь на сервере уже занят. Укажи другое имя или папку.");
    else
        Console.WriteLine($"Ошибка загрузки. Сервер вернул HTTP {(int)status}.");
}

static async Task DownloadFile(ApiClient api)
{
    if (!api.IsSignedIn)
    {
        Console.WriteLine("Войди через пункт 2, чтобы скачать файл");
        return;
    }

    Console.Write("Путь к файлу на сервере > ");
    string? server_path = Console.ReadLine();
    if (server_path == null) return;
    if (!server_path.StartsWith('/') || server_path.EndsWith('/'))
    {
        Console.WriteLine("Путь на сервере должен начинаться с / и заканчиваться именем файла");
        return;
    }

    Console.Write("Куда сохранить файл > ");
    string? output_path = Console.ReadLine();
    if (output_path == null) return;
    if (string.IsNullOrWhiteSpace(output_path) || output_path.EndsWith(Path.DirectorySeparatorChar)
        || output_path.EndsWith(Path.AltDirectorySeparatorChar) || output_path.Contains('\0'))
    {
        Console.WriteLine("Укажи локальный путь с именем файла");
        return;
    }
    output_path = Path.GetFullPath(output_path);
    if (Path.Exists(output_path))
    {
        Console.WriteLine("По этому пути уже есть файл или папка");
        return;
    }
    if (!Directory.Exists(Path.GetDirectoryName(output_path)))
    {
        Console.WriteLine("Папка для сохранения файла не найдена");
        return;
    }

    using FileStream encrypted = CreateTemporaryEncryptedFile();
    Console.WriteLine("Скачиваю зашифрованный файл");
    HttpStatusCode status = await api.DownloadFile(server_path, encrypted);
    if (status != HttpStatusCode.OK)
    {
        if (status == HttpStatusCode.Unauthorized)
            Console.WriteLine("Сессия истекла. Войди через пункт 2 и повтори скачивание.");
        else if (status == HttpStatusCode.NotFound)
            Console.WriteLine("Файл на сервере не найден");
        else if (status == HttpStatusCode.BadRequest)
            Console.WriteLine("Сервер отклонил путь файла");
        else
            Console.WriteLine($"Ошибка скачивания. Сервер вернул HTTP {(int)status}.");
        return;
    }

    encrypted.Position = 0;
    FileHeader header;
    try
    {
        header = FileEnvelope.ReadHeader(encrypted);
    }
    catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException)
    {
        throw new InvalidDataException("Скачанный файл не содержит корректный заголовок KP23", ex);
    }

    Console.WriteLine($"Алгоритм {header.Algorithm}, режим {header.Mode}");
    Console.Write("Пароль файла > ");
    string? password = ReadPassword();
    if (password == null) return;
    await FileEncryption.Decrypt(encrypted, header, output_path, password);
    Console.WriteLine($"Файл сохранён — {output_path}  {header.OriginalLength} байт");
}

static async Task DeleteFile(ApiClient api)
{
    if (!api.IsSignedIn)
    {
        Console.WriteLine("Войди через пункт 2, чтобы удалить файл");
        return;
    }

    Console.Write("Путь к файлу на сервере > ");
    string? server_path = Console.ReadLine();
    if (server_path == null) return;
    if (!server_path.StartsWith('/') || server_path.EndsWith('/'))
    {
        Console.WriteLine("Путь на сервере должен начинаться с / и заканчиваться именем файла");
        return;
    }

    Console.Write($"Чтобы удалить {server_path}, введи «да» > ");
    string? answer = Console.ReadLine();
    if (!string.Equals(answer?.Trim(), "да", StringComparison.OrdinalIgnoreCase))
    {
        Console.WriteLine("Удаление отменено");
        return;
    }

    HttpStatusCode status = await api.DeleteFile(server_path);
    if (status == HttpStatusCode.NoContent)
        Console.WriteLine($"Файл удалён — {server_path}");
    else if (status == HttpStatusCode.Unauthorized)
        Console.WriteLine("Сессия истекла. Войди через пункт 2 и повтори удаление.");
    else if (status == HttpStatusCode.NotFound)
        Console.WriteLine("Файл на сервере не найден");
    else if (status == HttpStatusCode.BadRequest)
        Console.WriteLine("Сервер отклонил путь файла");
    else
        Console.WriteLine($"Ошибка удаления. Сервер вернул HTTP {(int)status}.");
}

static FileStream CreateTemporaryEncryptedFile()
{
    string temporary_path = Path.Combine(Path.GetTempPath(), $"kursach-{Guid.NewGuid():N}.kp23");
    return new FileStream(temporary_path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536,
        FileOptions.Asynchronous | FileOptions.DeleteOnClose);
}

static T? ReadChoice<T>(string label) where T : struct, Enum
{
    T[] values = Enum.GetValues<T>();
    for (int i = 0; i < values.Length; i++)
    {
        Console.WriteLine($"{i + 1}. {values[i]}");
    }

    while (true)
    {
        Console.Write($"{label} > ");
        string? value = Console.ReadLine();
        if (value == null) return null;
        if (int.TryParse(value, out int number) && number >= 1 && number <= values.Length)
            return values[number - 1];
        Console.WriteLine("Выбери номер из списка");
    }
}
