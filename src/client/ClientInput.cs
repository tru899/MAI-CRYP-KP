using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace client;

internal static class ClientInput
{
    private static readonly UTF8Encoding utf8 = new UTF8Encoding(false, true);

    public static void RemoveLastCharacter(StringBuilder value)
    {
        if (value.Length == 0) return;
        int last = value.Length - 1;
        if (last > 0 && char.IsSurrogatePair(value[last - 1], value[last]))
            value.Length -= 2;
        else
            value.Length--;
    }

    public static string? CheckPassword(string? password)
    {
        if (password == null) return null;
        try
        {
            utf8.GetByteCount(password);
            return password;
        }
        catch (EncoderFallbackException)
        {
            throw new InvalidDataException("Пароль содержит незавершённый символ. Введи его заново.");
        }
    }

    public static FileStream OpenInputFile(string path)
    {
        const string FILE_REQUIRED = "Выбери обычный файл для загрузки";
        if (!File.Exists(path)) throw new InvalidDataException("Локальный файл не найден");

        if (!OperatingSystem.IsWindows())
        {
            ProcessStartInfo options = new ProcessStartInfo
            {
                FileName = File.Exists("/bin/test") ? "/bin/test" : "/usr/bin/test",
                UseShellExecute = false,
                ArgumentList = { "-f", path }
            };
            try
            {
                using Process check = Process.Start(options)!;
                check.WaitForExit();
                if (check.ExitCode != 0) throw new InvalidDataException(FILE_REQUIRED);
            }
            catch (Win32Exception ex)
            {
                throw new IOException("Не удалось проверить тип локального файла", ex);
            }
        }

        try
        {
            FileStream input = File.OpenRead(path);
            if (input.CanSeek) return input;
            input.Dispose();
        }
        catch (NotSupportedException)
        {
            throw new InvalidDataException(FILE_REQUIRED);
        }
        throw new InvalidDataException(FILE_REQUIRED);
    }
}
