"""Linux WebKitGTK backend. Only capture WB Chat's own authenticated API requests."""
import json
import sys
from urllib.parse import unquote, urlsplit

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("WebKit2", "4.1")
gi.require_version("Soup", "3.0")
from gi.repository import Gtk, WebKit2

ORIGIN = "https://chat.wb.ru"
credentials = None
user_id = None
context = WebKit2.WebContext.new_ephemeral()
view = WebKit2.WebView.new_with_context(context)
window = Gtk.Window(title="Вход в ВБ Чат для ToTS")
popups = {}
window.set_default_size(1120, 780)
layout = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
window.add(layout)
notice = Gtk.Label(label="Войдите в свой аккаунт ВБ Чата.")
layout.pack_start(notice, False, False, 8)
save = Gtk.Button(label="Сохранить сессию для ToTS")
save.set_sensitive(False)
layout.pack_end(save, False, False, 0)
layout.pack_start(view, True, True, 0)


def inspect(request):
    global credentials, user_id
    url = urlsplit(request.get_uri())
    if (url.scheme, url.netloc) != ("https", "chat.wb.ru"):
        return
    parts = url.path.split("/")
    if len(parts) != 7 or parts[1:5] != ["api", "platform", "v2", "users"] or parts[6] != "privacySettings":
        return
    headers = request.get_http_headers()
    if not headers:
        return
    bearer = headers.get_one("Authorization")
    if not bearer or not bearer.startswith("Bearer "):
        return
    candidate = {
        "version": 1,
        "access_token": bearer.removeprefix("Bearer "),
        "validation_key": headers.get_one("x-wbid-sdk-validation-key"),
    }
    user_id = unquote(parts[5])
    credentials = candidate
    if credentials and user_id:
        save.set_sensitive(True)
        notice.set_text("Сессия ВБ Чата готова к сохранению.")


def resource_started(_view, resource, request):
    if request.get_uri().startswith(ORIGIN + "/api/platform/v2/users/"):
        resource.connect("sent-request", lambda _resource, req, _response: inspect(req))


def save_session(_button):
    if credentials and user_id:
        json.dump(dict(credentials, user_id=user_id), sys.stdout)
        sys.stdout.flush()
        Gtk.main_quit()


def load_failed(_view, _event, _uri, _error):
    notice.set_text("Страница ВБ Чата не загрузилась.")
    return False


def create_popup(parent, _navigation):
    child = WebKit2.WebView.new_with_related_view(parent)
    popup = Gtk.Window(title="Авторизация через ВБ ID", transient_for=window)
    popup.set_default_size(710, 720)
    popup.add(child)
    popups[child] = popup
    setup_view(child)
    child.connect("ready-to-show", lambda _child: popup.show_all())
    child.connect("close", lambda _child: popup.destroy())
    popup.connect("destroy", lambda _popup: popups.pop(child, None))
    return child


def process_terminated(_view, reason):
    print(f"WebKitGTK: {reason.value_nick}", file=sys.stderr, flush=True)
    notice.set_text("Веб-страница завершилась. Перезапустите вход.")


def setup_view(webview):
    webview.get_settings().set_hardware_acceleration_policy(
        WebKit2.HardwareAccelerationPolicy.NEVER
    )
    webview.connect("create", create_popup)
    webview.connect("resource-load-started", resource_started)
    webview.connect("load-failed", load_failed)
    webview.connect("web-process-terminated", process_terminated)
    webview.connect("permission-request", lambda _view, request: (request.deny(), True)[1])


setup_view(view)
save.connect("clicked", save_session)
window.connect("destroy", Gtk.main_quit)
window.show_all()
view.load_uri(ORIGIN)
Gtk.main()
