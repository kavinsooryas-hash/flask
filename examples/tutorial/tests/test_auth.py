import pytest
from flask import g
from flask import session
from werkzeug.security import check_password_hash

from flaskr.db import get_db


def test_register(client, app):
    # test that viewing the page renders without template errors
    assert client.get("/auth/register").status_code == 200

    # test that successful registration redirects to the login page
    response = client.post("/auth/register", data={"username": "a", "password": "a"})
    assert response.headers["Location"] == "/auth/login"

    # test that the user was inserted into the database
    with app.app_context():
        user = get_db().execute(
            "SELECT * FROM user WHERE username = 'a'"
        ).fetchone()
        assert user is not None
        assert user["password"] != "a"
        assert check_password_hash(user["password"], "a")


@pytest.mark.parametrize(
    ("username", "password", "message"),
    (
        ("", "", b"Username is required."),
        ("   ", "test", b"Username is required."),
        ("a", "", b"Password is required."),
        ("test", "test", b"already registered"),
        ("a" * 129, "test", b"Username must be at most 128 characters."),
        ("a", "a" * 129, b"Password must be at most 128 characters."),
    ),
)
def test_register_validate_input(client, username, password, message):
    response = client.post(
        "/auth/register", data={"username": username, "password": password}
    )
    assert message in response.data


def test_login(client, auth):
    # test that viewing the page renders without template errors
    assert client.get("/auth/login").status_code == 200

    # test that successful login redirects to the index page
    response = auth.login()
    assert response.headers["Location"] == "/"

    # login request set the user_id in the session
    # check that the user is loaded from the session
    with client:
        client.get("/")
        assert session["user_id"] == 1
        assert g.user["username"] == "test"


@pytest.mark.parametrize(
    ("username", "password", "message"),
    (
        ("", "", b"Username is required."),
        ("   ", "test", b"Username is required."),
        ("test", "", b"Password is required."),
        ("a", "test", b"Invalid username or password."),
        ("test", "wrong", b"Invalid username or password."),
    ),
)
def test_login_validate_input(auth, username, password, message):
    response = auth.login(username, password)
    assert message in response.data


def test_login_replaces_existing_session(client, auth):
    with client.session_transaction() as session:
        session["other"] = "value"

    response = auth.login()
    assert response.headers["Location"] == "/"

    with client:
        client.get("/")

        with client.session_transaction() as session:
            assert session["user_id"] == 1
            assert "other" not in session


def test_stale_user_id_does_not_load_user(client, app):
    with client.session_transaction() as session:
        session["user_id"] = 999

    with client:
        client.get("/")
        assert g.user is None


def test_login_oversized_input(auth):
    response = auth.login("a" * 129, "test")
    assert b"Username must be at most 128 characters." in response.data

    response = auth.login("test", "a" * 129)
    assert b"Password must be at most 128 characters." in response.data


def test_logout_requires_post(client, auth):
    auth.login()

    assert client.get("/auth/logout").status_code == 405


def test_session_cookie_configuration(app):
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_logout(client, auth):
    auth.login()

    with client:
        auth.logout()
        assert "user_id" not in session
