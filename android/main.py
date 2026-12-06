"""TG MiniApp Audit — aplikasi Android (Kivy).

Layar 1 "Audit": audit URL Mini App Telegram, hasil berwarna per severity.
Layar 2 "InitData": validasi hash initData + buat sampel palsu (lokal saja).

Panggilan jaringan jalan di thread latar supaya UI tidak beku.
Hanya untuk Mini App milikmu sendiri, atau yang ada izin tertulis
untuk diuji.
"""

import threading

from kivy.app import App
from kivy.clock import Clock
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.gridlayout import GridLayout
from kivy.uix.label import Label
from kivy.uix.screenmanager import Screen, ScreenManager
from kivy.uix.scrollview import ScrollView
from kivy.uix.textinput import TextInput

import audit_core

SEV_COLORS = {
    "HIGH": (1, 0.35, 0.35, 1),
    "MEDIUM": (1, 0.62, 0.2, 1),
    "LOW": (1, 0.85, 0.25, 1),
    "INFO": (0.75, 0.75, 0.75, 1),
}


def wrapped_label(text, color=(1, 1, 1, 1), font_size="15sp"):
    """Label yang membungkus teks dan mengatur tingginya sendiri."""
    lbl = Label(text=text, color=color, font_size=font_size,
                size_hint_y=None, halign="left", valign="top")
    lbl.bind(width=lambda inst, w: setattr(inst, "text_size", (w, None)))
    lbl.bind(texture_size=lambda inst, ts: setattr(inst, "height", ts[1]))
    return lbl


def nav_bar(manager, active):
    """Bar atas untuk pindah layar."""
    bar = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(8))
    b1 = Button(text="Audit", on_release=lambda *_: setattr(manager, "current", "audit"))
    b2 = Button(text="InitData", on_release=lambda *_: setattr(manager, "current", "initdata"))
    b1.disabled = (active == "audit")
    b2.disabled = (active == "initdata")
    bar.add_widget(b1)
    bar.add_widget(b2)
    return bar


class AuditScreen(Screen):
    def __init__(self, manager, **kwargs):
        super().__init__(name="audit", **kwargs)
        root = BoxLayout(orientation="vertical", padding=dp(10), spacing=dp(8))

        root.add_widget(nav_bar(manager, "audit"))
        root.add_widget(Label(text="TG MiniApp Audit",
                              font_size="20sp", size_hint_y=None, height=dp(30)))

        self.url_input = TextInput(
            hint_text="URL Mini App, mis. https://contoh.com/app",
            multiline=False, size_hint_y=None, height=dp(44))
        root.add_widget(self.url_input)

        self.audit_btn = Button(text="Audit", size_hint_y=None, height=dp(48))
        self.audit_btn.bind(on_release=self.start_audit)
        root.add_widget(self.audit_btn)

        self.status = Label(text="Hanya untuk Mini App milikmu sendiri / ada izin tertulis.",
                            font_size="13sp", size_hint_y=None, height=dp(24))
        root.add_widget(self.status)

        self.results_grid = GridLayout(cols=1, size_hint_y=None, spacing=dp(6))
        self.results_grid.bind(minimum_height=self.results_grid.setter("height"))
        scroll = ScrollView()
        scroll.add_widget(self.results_grid)
        root.add_widget(scroll)

        self.add_widget(root)

    def start_audit(self, *_):
        url = self.url_input.text.strip()
        if not url:
            self.status.text = "Masukkan URL dulu."
            return
        self.audit_btn.disabled = True
        self.status.text = "Memeriksa..."
        self.results_grid.clear_widgets()
        threading.Thread(target=self._run_audit, args=(url,), daemon=True).start()

    def _run_audit(self, url):
        try:
            res = audit_core.audit(url)
        except Exception as e:  # noqa: BLE001 - tampilkan ke UI
            res = {"target": url, "error": str(e), "findings": []}
        Clock.schedule_once(lambda *_: self.show_result(res))

    def show_result(self, res):
        self.audit_btn.disabled = False
        grid = self.results_grid
        grid.clear_widgets()
        if res.get("error"):
            self.status.text = "Gagal — lihat detail di bawah."
            grid.add_widget(wrapped_label("Error: " + res["error"],
                                          SEV_COLORS["HIGH"]))
            return
        counts = {}
        for f in res["findings"]:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        summary = " | ".join(
            f"{s}={counts.get(s, 0)}" for s in ("HIGH", "MEDIUM", "LOW", "INFO"))
        self.status.text = f"Selesai — {res.get('final_url', res['target'])}"
        grid.add_widget(wrapped_label(summary, (1, 1, 1, 1), "16sp"))
        if not res["findings"]:
            grid.add_widget(wrapped_label("Tidak ada temuan.",
                                          SEV_COLORS["INFO"]))
            return
        for f in res["findings"]:
            text = f"[{f['severity']}] {f['title']}\n{f['detail']}"
            if f.get("evidence"):
                text += f"\nBukti: {f['evidence']}"
            grid.add_widget(wrapped_label(text, SEV_COLORS[f["severity"]]))


class InitDataScreen(Screen):
    def __init__(self, manager, **kwargs):
        super().__init__(name="initdata", **kwargs)
        root = BoxLayout(orientation="vertical", padding=dp(10), spacing=dp(8))

        root.add_widget(nav_bar(manager, "initdata"))
        root.add_widget(Label(text="Validasi initData (lokal)",
                              font_size="20sp", size_hint_y=None, height=dp(30)))

        root.add_widget(Label(text="Bot token:", halign="left",
                              size_hint_y=None, height=dp(22)))
        self.token_input = TextInput(hint_text="123456:ABC-DEF...",
                                     password=True, multiline=False,
                                     size_hint_y=None, height=dp(44))
        root.add_widget(self.token_input)

        root.add_widget(Label(text="initData:", halign="left",
                              size_hint_y=None, height=dp(22)))
        self.data_input = TextInput(
            hint_text="user={...}&auth_date=...&hash=...",
            multiline=True, size_hint_y=None, height=dp(120))
        root.add_widget(self.data_input)

        row = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(8))
        b1 = Button(text="Validasi")
        b1.bind(on_release=self.do_validate)
        b2 = Button(text="Buat Sampel Palsu")
        b2.bind(on_release=self.do_tamper)
        row.add_widget(b1)
        row.add_widget(b2)
        root.add_widget(row)

        self.result_grid = GridLayout(cols=1, size_hint_y=None, spacing=dp(6))
        self.result_grid.bind(minimum_height=self.result_grid.setter("height"))
        scroll = ScrollView()
        scroll.add_widget(self.result_grid)
        root.add_widget(scroll)

        self.add_widget(root)

    def _show(self, text, color=(1, 1, 1, 1)):
        self.result_grid.clear_widgets()
        self.result_grid.add_widget(wrapped_label(text, color))

    def do_validate(self, *_):
        token = self.token_input.text.strip()
        data = self.data_input.text.strip()
        if not token or not data:
            self._show("Isi bot token dan initData dulu.", SEV_COLORS["HIGH"])
            return
        try:
            res = audit_core.validate(token, data)
        except Exception as e:  # noqa: BLE001
            self._show("Error: " + str(e), SEV_COLORS["HIGH"])
            return
        if res["valid"]:
            age = res.get("auth_age_seconds")
            text = "VALID — hash cocok."
            if age is not None:
                text += f"\nUmur auth_date: {age} detik."
            self._show(text, (0.4, 1, 0.4, 1))
        else:
            self._show("TIDAK VALID — " + res.get("reason", "?"),
                       SEV_COLORS["HIGH"])

    def do_tamper(self, *_):
        data = self.data_input.text.strip()
        if not data:
            self._show("Isi initData dulu.", SEV_COLORS["HIGH"])
            return
        try:
            fake = audit_core.tamper(data)
        except Exception as e:  # noqa: BLE001
            self._show("Error: " + str(e), SEV_COLORS["HIGH"])
            return
        self._show("Sampel palsu (user.id diubah, hash lama dipertahankan):\n\n"
                   + fake + "\n\nKirim ini ke backend-mu sendiri — "
                   "server yang benar HARUS menolaknya.",
                   SEV_COLORS["MEDIUM"])


class TGMiniAppAuditApp(App):
    def build(self):
        sm = ScreenManager()
        sm.add_widget(AuditScreen(sm))
        sm.add_widget(InitDataScreen(sm))
        return sm


if __name__ == "__main__":
    TGMiniAppAuditApp().run()
