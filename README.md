# Защищённый REST API

API личных заметок на Python 3.12, Flask и SQLite.

## Запуск

Команды выполняются из корня проекта. При первой настройке:

~~~bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scripts/init_env.py
~~~

Обычный запуск:

~~~bash
source .venv/bin/activate
python app.py
~~~

Сервер: http://127.0.0.1:8080. Остановка — Ctrl+C.

## API

Адрес: http://127.0.0.1:8080. Тела запросов и ответов — JSON.

| Метод | Назначение | Доступ | Успешный ответ |
| --- | --- | --- | --- |
| POST /auth/login | Вход по username и password | Без токена | 200: accessToken, tokenType, expiresIn |
| GET /api/data | Получение своих заметок | Bearer JWT | 200: массив заметок |
| POST /api/notes | Создание заметки с title и content | Bearer JWT | 201: id, title, content |

Логин и пароль задаются в .env через BOOTSTRAP_USERNAME и BOOTSTRAP_PASSWORD.

~~~bash
curl http://127.0.0.1:8080/auth/login \
  -H 'Content-Type: application/json' \
  --data '{"username":"labuser","password":"<пароль из .env>"}'
~~~

Для защищённых методов TOKEN — значение accessToken из ответа входа:

~~~bash
TOKEN='<accessToken>'

curl http://127.0.0.1:8080/api/data \
  -H "Authorization: Bearer $TOKEN"

curl http://127.0.0.1:8080/api/notes \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"title":"First note","content":"Hello"}'
~~~

Неверные реквизиты или JWT возвращают 401. Невалидные поля — 400.
Ограничения: title — 1–160 символов, content — 1–4000; строки из одних пробелов запрещены.

## Меры защиты

- **SQLi:** все пользовательские значения передаются отдельно от SQL через параметры ? в sqlite3.execute; конкатенация ввода с SQL не используется.
- **XSS:** title и content экранируются через html.escape(..., quote=True) при создании и чтении заметок. Ответы имеют тип application/json и заголовок X-Content-Type-Options: nosniff.
- **Пароли:** в БД сохраняются только scrypt-хэши с параметрами 32768:8:1 и случайной солью. Проверка выполняется через Werkzeug check_password_hash.
- **JWT:** HS256, срок действия 15 минут. Секрет хранится в JWT_SECRET вне кода. Перед защищёнными запросами проверяются подпись, issuer, audience, обязательные sub/iss/aud/iat/exp, время действия и существование пользователя в БД.
- **Доступ к данным:** владелец определяется по проверенному JWT; SQL-выборка ограничена owner_id текущего пользователя. Передать владельца заметки в запросе нельзя.
- **Валидация:** проверяются состав полей, типы и длина; размер тела ограничен 64 KiB. Ошибки возвращаются без пользовательского ввода и traceback.

## Проверки безопасности

[GitHub Actions](.github/workflows/ci.yml): Bandit (SAST), Snyk и pip-audit (SCA), запуск при push и pull request.

[Успешный запуск CI](https://github.com/grigory222/infosec-lab1/actions/runs/47538849705).

### Bandit (SAST)

![Отчёт Bandit из GitHub Actions](docs/screenshots/bandit.png)

### Snyk (SCA)

![Отчёт Snyk из GitHub Actions](docs/screenshots/snyk.png)
