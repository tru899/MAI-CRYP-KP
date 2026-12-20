using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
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

    private static bool NeedsEscape(char c) =>
        char.IsControl(c) || char.GetUnicodeCategory(c) is UnicodeCategory.Format
            or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator;

    public static string EscapePath(string path)
    {
        StringBuilder result = new StringBuilder();
        foreach (char c in path)
        {
            if (c == '\\') result.Append(@"\\");
            else if (NeedsEscape(c)) result.Append($"\\u{(int)c:X4}");
            else result.Append(c);
        }
        return result.ToString();
    }

    public static string ParsePath(string path)
    {
        if (!path.Contains('\\')) return path;
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < path.Length; i++)
        {
            if (path[i] != '\\') result.Append(path[i]);
            else if (i + 1 < path.Length && path[i + 1] == '\\')
            {
                result.Append('\\');
                i++;
            }
            else if (i + 5 < path.Length && path[i + 1] == 'u'
                && ushort.TryParse(path.AsSpan(i + 2, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort code)
                && NeedsEscape((char)code))
            {
                result.Append((char)code);
                i += 5;
            }
            else throw new InvalidDataException("Скопируй путь целиком из списка файлов");
        }
        return result.ToString();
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
