import hmac
import os

from flask import Flask, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-key-change-me")

# Эталонные учётные данные: из переменных окружения или значения по умолчанию
USERS = {
    os.environ.get("APP_USER", "admin"): os.environ.get("APP_PASSWORD", "123456"),
}


def check_credentials(username, password):
    """Сверяет логин и пароль с эталонными значениями."""
    expected = USERS.get(username)
    if expected is None:
        return False
    # compare_digest защищает от атак по времени ответа
    return hmac.compare_digest(expected.encode("utf-8"), password.encode("utf-8"))


@app.route("/")
def index():
    """Страница с формой входа (index.html)."""
    return render_template("index.html", error=None, username="")


@app.route("/login", methods=["POST"])
def login():
    """Проверка логина и пароля, обработка ошибок, переход при успехе."""
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    # Валидация: пустые поля
    if not username or not password:
        return render_template(
            "index.html", error="Заполните имя пользователя и пароль", username=username
        )

    # try/except вокруг проверки
    try:
        is_valid = check_credentials(username, password)
    except Exception:
        return render_template(
            "index.html", error="Ошибка при проверке данных. Попробуйте позже", username=username
        )

    if not is_valid:
        return render_template(
            "index.html", error="Неверное имя пользователя или пароль", username=username
        )

    # Успех: запоминаем пользователя и переходим на login.html
    session["user"] = username
    return redirect(url_for("login_page"))


@app.route("/welcome")
def login_page():
    """Страница после успешного входа (login.html)."""
    if "user" not in session:
        return redirect(url_for("index"))
    return render_template("login.html", username=session["user"])


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(debug=True)
