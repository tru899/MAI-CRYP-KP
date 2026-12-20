# Курсовой проект по криптографии

**Вариант 23 — RC5 и MAGENTA.**

Файловое хранилище с шифрованием на стороне клиента. Консольный клиент на C# регистрирует пользователя, выполняет вход и работает с файлами через REST API. При загрузке клиент шифрует файл и отправляет его на сервер. При скачивании клиент сам определяет параметры шифрования по сохранённым данным и расшифровывает файл после ввода пароля. Сервер хранит зашифрованные файлы на диске, а учётные записи и сессии — в PostgreSQL.

## Запуск

Нужны .NET 10 SDK и запущенный Docker. Оба терминала открой в каталоге `labs_5_sem/crypto/kursach`.

**Терминал 1 — PostgreSQL и сервер**

При первом запуске создай контейнер PostgreSQL:

```bash
docker run -d --name kursach-pg -p 127.0.0.1:55432:5432 \
  -e POSTGRES_DB=kursach -e POSTGRES_USER=kursach -e POSTGRES_PASSWORD=local_demo \
  -v kursach-pg-data:/var/lib/postgresql/data postgres:16
```

Если контейнер уже создан, не повторяй `docker run`: для остановленного контейнера выполни `docker start kursach-pg`, а для запущенного этот шаг пропусти. Перед запуском сервера дождись, пока PostgreSQL начнёт принимать подключения:

```bash
docker exec kursach-pg pg_isready -h 127.0.0.1 -U kursach -d kursach
```

Запусти сервер и дождись строки `Now listening on: http://127.0.0.1:5050`:

```bash
export ConnectionStrings__Postgres='Host=127.0.0.1;Port=55432;Database=kursach;Username=kursach;Password=local_demo'
dotnet run --project src/server/server.csproj -- --urls http://127.0.0.1:5050
```

**Терминал 2 — клиент**

```bash
dotnet run --project src/client/client.csproj
```

Клиент покажет меню и по умолчанию использует адрес `http://127.0.0.1:5050`. Если порт 5050 занят другим процессом, замени его в команде запуска сервера, например на 5095, и передай тот же адрес клиенту:

```bash
dotnet run --project src/client/client.csproj -- http://127.0.0.1:5095
```

## Тесты

Выполнять команды из каталога `kursach`. Для тестов криптографии и клиента сервер и PostgreSQL не нужны:

```bash
dotnet test tests/crypto_context.Tests/crypto_context.Tests.csproj
dotnet test tests/client.Tests/client.Tests.csproj
```

**Серверные тесты** сами запускают сервер, но им нужна отдельная PostgreSQL. Запусти временный контейнер на порту 55433, чтобы не использовать базу основного приложения:

```bash
docker run -d --rm --name kursach-test-pg -p 127.0.0.1:55433:5432 \
  -e POSTGRES_DB=review -e POSTGRES_USER=review \
  -e POSTGRES_PASSWORD=kurstest-local postgres:16

docker exec kursach-test-pg pg_isready -h 127.0.0.1 -U review -d review
```

Когда проверка выдаст `accepting connections`, запусти тесты:

```bash
TEST_POSTGRES='Host=127.0.0.1;Port=55433;Database=review;Username=review;Password=kurstest-local' \
DOTNET_USE_POLLING_FILE_WATCHER=1 \
dotnet test tests/server.Tests/server.Tests.csproj --blame-hang --blame-hang-timeout 2m
```

Без `TEST_POSTGRES` серверные тесты пропускаются. После прогона останови временную БД:

```bash
docker stop kursach-test-pg
```

## Пример демо

Запусти PostgreSQL, сервер и клиент по инструкции выше. Демо использует файлы `demo/hello.txt` и `demo/fun.JPG`. Проверь их из каталога проекта в отдельном терминале:

```bash
ls -l demo/hello.txt demo/fun.JPG
```

1. **Войти.** Пункт **1** регистрирует новый демо-аккаунт, **2** выполняет вход, **3** показывает список файлов. Для нового аккаунта список пуст. Если используешь старый аккаунт и указанные ниже пути уже заняты, выбери новые имена на сервере и используй их также при скачивании и удалении.
2. **Загрузить.** Дважды выбери **4 — Загрузить файл** и введи параметры:

   | Локальный файл | Путь на сервере | Алгоритм | Режим | Набивка |
   | --- | --- | --- | --- | --- |
   | `demo/hello.txt` | `/hello.enc` | **1** — RC5 | **1** — ECB | **1** — ZEROS |
   | `demo/fun.JPG` | `/fun.enc` | **2** — MAGENTA | **6** — CTR | Не запрашивается |

   Для каждой загрузки введи и подтверди пароль файла. Через **3** проверь, что видны оба файла и их размеры. В исходном прогоне было **152** и **74 027 байт**. Если повторно загрузить по занятому пути, клиент сообщит об ошибке, не перезаписав файл.
3. **Скачать.** Выбери **5 — Скачать файл**. Для `/hello.enc` укажи `demo/hello-dec.txt`, для `/fun.enc` — `demo/fun-dec.jpg`. Введи пароль, заданный именно для этого файла. Алгоритм и режим клиент определит сам. Если результаты прошлого прогона уже лежат по этим путям, укажи новые имена и подставь их в команды ниже. Клиент не перезаписывает существующие файлы.
4. **Сравнить.** В отдельном терминале из каталога проекта сравни исходники и скачанные копии:

   ```bash
   cmp demo/hello.txt demo/hello-dec.txt &&
   cmp demo/fun.JPG demo/fun-dec.jpg &&
   echo "Оба файла совпали побайтно"
   ```

5. **Удалить.** В клиенте выбери **6 — Удалить файл**, укажи `/hello.enc` и подтверди словом `да`. Через **3** убедись, что `/hello.enc` исчез, а `/fun.enc` остался. **0** завершает работу клиента.

**Дополнительно: пустой файл.** Загрузи `demo/empty.txt` как `/empty.enc`: **MAGENTA (2) → RD (7)**, без набивки. Скачай его в новый файл, например `demo/empty-dec.txt`, и проверь, что он занимает 0 байт:

```bash
wc -c demo/empty-dec.txt
```
