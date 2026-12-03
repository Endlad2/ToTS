"""Chromium app-mode fallback with a private DevTools pipe."""
import collections
import fcntl
import json
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit

ORIGIN = "https://chat.wb.ru"
PRIVACY_PATH = re.compile(r"/api/platform/v2/users/([^/]+)/privacySettings")
OAUTH_TOKEN_URL = ORIGIN + "/oauth-bff/api/v1/token"
COMMAND_SIZE_LIMIT = 8 * 1024 * 1024


def chromium_command():
    for name in ("google-chrome", "chromium", "chromium-browser"):
        path = shutil.which(name)
        if path:
            return path
    raise RuntimeError("Установите Chromium или Google Chrome для входа в ВБ Чат.")


def open_browser(profile):
    to_read, to_write = os.pipe()
    from_read, from_write = os.pipe()
    child_read = fcntl.fcntl(to_read, fcntl.F_DUPFD_CLOEXEC, 10)
    child_write = fcntl.fcntl(from_write, fcntl.F_DUPFD_CLOEXEC, 10)
    browser = chromium_command()
    try:
        pid = os.posix_spawn(
            browser,
            [
                browser,
                "--remote-debugging-pipe",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-sync",
                f"--user-data-dir={profile}",
                f"--app={ORIGIN}",
            ],
            os.environ,
            file_actions=[
                (os.POSIX_SPAWN_DUP2, child_read, 3),
                (os.POSIX_SPAWN_DUP2, child_write, 4),
                (os.POSIX_SPAWN_OPEN, 1, "/dev/null", os.O_WRONLY, 0),
                (os.POSIX_SPAWN_OPEN, 2, "/dev/null", os.O_WRONLY, 0),
            ],
        )
    except OSError:
        os.close(to_write)
        os.close(from_read)
        raise
    finally:
        for fd in (to_read, from_write, child_read, child_write):
            os.close(fd)
    return pid, to_write, from_read


def send(fd, identifier, method, params, session_id=None):
    command = {"id": identifier, "method": method, "params": params}
    if session_id:
        command["sessionId"] = session_id
    payload = memoryview(json.dumps(command).encode() + b"\0")
    while payload:
        payload = payload[os.write(fd, payload):]


def messages(fd):
    buffer = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(fd, selectors.EVENT_READ)
        while selector.select(timeout=600):
            block = os.read(fd, 64 * 1024)
            if not block:
                return
            buffer.extend(block)
            if len(buffer) > COMMAND_SIZE_LIMIT:
                raise RuntimeError("Слишком большой ответ окна ВБ Чата.")
            while (end := buffer.find(b"\0")) >= 0:
                yield json.loads(buffer[:end])
                del buffer[:end + 1]


def privacy_user(url):
    parsed = urlsplit(url)
    if (parsed.scheme, parsed.netloc) != ("https", "chat.wb.ru"):
        return None
    match = PRIVACY_PATH.fullmatch(parsed.path)
    return unquote(match[1]) if match else None


def session_file(user_id, headers):
    headers = {key.lower(): value for key, value in headers.items()}
    auth = headers.get("authorization", "")
    if not auth.startswith("Bearer ") or not auth[7:]:
        return None
    return {
        "version": 1,
        "user_id": user_id,
        "access_token": auth[7:],
        "validation_key": headers.get("x-wbid-sdk-validation-key"),
    }


def confirm_save():
    return subprocess.run(
        [
            "zenity", "--question", "--title=ВБ Чат для ToTS",
            "--text=Сохранить сессию текущего аккаунта ВБ Чата для ToTS?",
            "--ok-label=Сохранить", "--cancel-label=Отмена",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0


def login(write_fd, read_fd):
    send(write_fd, 1, "Target.setAutoAttach", {
        "autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True,
    })
    requests = collections.OrderedDict()
    extra_headers = collections.OrderedDict()
    token_requests = set()
    token_responses = set()
    validation_keys = collections.OrderedDict()
    candidate = None
    command_id = 1
    for message in messages(read_fd):
        method = message.get("method")
        args = message.get("params", {})
        context = message.get("sessionId")
        if method == "Target.attachedToTarget":
            if args["targetInfo"]["type"] == "page":
                command_id += 1
                send(write_fd, command_id, "Network.enable", {}, args["sessionId"])
        elif message.get("id") in token_responses:
            token_responses.remove(message["id"])
            body = message.get("result", {}).get("body")
            try:
                token = json.loads(body) if body else {}
            except json.JSONDecodeError:
                token = {}
            access_token = token.get("accessToken")
            validation_key = token.get("validationKey")
            if isinstance(access_token, str) and isinstance(validation_key, str) and validation_key:
                validation_keys[access_token] = validation_key
        elif method and method.startswith("Network.") and "requestId" in args:
            key = (context, args["requestId"])
            if method == "Network.requestWillBeSent":
                request = args["request"]
                user_id = privacy_user(request["url"])
                if user_id and request["method"] == "GET":
                    requests[key] = (user_id, auth_headers(request["headers"]))
            elif method == "Network.requestWillBeSentExtraInfo":
                headers = auth_headers(args["headers"])
                if "authorization" in headers:
                    extra_headers[key] = headers
            elif method == "Network.responseReceived":
                request = requests.pop(key, None)
                headers = extra_headers.pop(key, {})
                response = args["response"]
                if response["status"] == 200 and response["url"] == OAUTH_TOKEN_URL:
                    token_requests.add(key)
                if request and response["status"] == 200 and privacy_user(response["url"]) == request[0]:
                    candidate = session_file(request[0], {**request[1], **headers})
            elif method == "Network.loadingFinished" and key in token_requests:
                token_requests.remove(key)
                command_id += 1
                token_responses.add(command_id)
                send(write_fd, command_id, "Network.getResponseBody", {"requestId": key[1]}, context)
        if candidate:
            key = candidate["validation_key"] or validation_keys.get(candidate["access_token"])
            if key:
                candidate["validation_key"] = key
                if confirm_save():
                    return candidate
                candidate = None
        for items in (requests, extra_headers, validation_keys):
            if len(items) > 256:
                items.popitem(last=False)
    return None


def auth_headers(headers):
    allowed = {"authorization", "x-wbid-sdk-validation-key"}
    return {key.lower(): value for key, value in headers.items() if key.lower() in allowed}


def profile_directory(state, name):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name):
        raise RuntimeError("Укажи имя профиля из латинских букв, цифр, точек или дефисов.")
    os.umask(0o077)
    path = Path(state) / "wb-chat_login" / "profiles" / name
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError("Каталог профиля Chromium должен принадлежать пользователю и иметь права 0700.")
    return path


def main():
    directory = profile_directory(sys.argv[1], sys.argv[2])
    with (directory / ".wb-chat-login.lock").open("a") as profile_lock:
        try:
            fcntl.flock(profile_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Этот профиль Chromium уже открыт.", file=sys.stderr)
            return
        run_profile(directory)


def run_profile(directory):
    pid, write_fd, read_fd = open_browser(directory)
    try:
        session = login(write_fd, read_fd)
        if session:
            json.dump(session, sys.stdout)
    finally:
        try:
            send(write_fd, 999999, "Browser.close", {})
        except OSError:
            pass
        os.close(write_fd)
        os.close(read_fd)
        for _ in range(20):
            if os.waitpid(pid, os.WNOHANG)[0]:
                break
            time.sleep(0.1)
        else:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


if __name__ == "__main__":
    main()
