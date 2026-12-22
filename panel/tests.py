from django.conf import settings
from django.db import connection
from django.test import TestCase, Client
from django.core.files.uploadedfile import SimpleUploadedFile
from engines import xray
from collector import codec, collect
from panel.models import Server

class PanelTests(TestCase):
    def test_key_required(self):
        self.assertEqual(Client().get("/", HTTP_HOST="localhost").status_code, 403)

    def test_add_and_render(self):
        c = Client(HTTP_HOST="localhost")
        c.cookies["raha_key"] = settings.PANEL_KEY
        r = c.post("/", {"action": "add", "text": "trojan://p@a.example:443#a\nsocks://192.168.1.2:1080"})
        self.assertEqual((r.status_code, Server.objects.count()), (302, 2))
        for data in ({"action": "user_add", "name": "u", "gb": "1", "days": "1"},
                     {"action": "split", "split_mode": "bypass", "items": "example.com"}):
            self.assertEqual(c.post("/", data).status_code, 302)
        self.assertContains(c.get("/servers/"), "a.example")

    def test_links_are_encrypted_on_disk(self):
        link = "trojan://secretpw@a.example:443#a"
        xray.add(link)
        xray.add(link)
        with connection.cursor() as c:
            c.execute("select link from panel_server")
            stored = [r[0] for r in c.fetchall()]
        self.assertEqual(len(stored), 1)
        self.assertNotIn("secretpw", stored[0])
        self.assertEqual(Server.objects.get(link=link).link, link)

    def test_import_file(self):
        c = Client(HTTP_HOST="localhost")
        c.cookies["raha_key"] = settings.PANEL_KEY
        f = SimpleUploadedFile("a.txt", b"trojan://p@b.example:443#b")
        self.assertEqual(c.post("/", {"action": "import", "file": f}).status_code, 302)
        self.assertEqual(Server.objects.count(), 1)

    def test_share_code(self):
        code = codec.encode("https://a.example/sub", "long passphrase", 1)
        self.assertEqual(codec.decode(code, "long passphrase"), "https://a.example/sub")
        link = "vless://u@a.example:443"
        self.assertEqual(codec.decode(codec.encode(link, "long passphrase"), "long passphrase"), link)
        for bad, word in ((code[:-4] + "AAA=", "long passphrase"), (code, "wrong passphrase")):
            with self.assertRaises(ValueError): codec.decode(bad, word)

    def test_collect_posts_and_dedup(self):
        page = '<div data-post="x/1"><div>hi<br/>trojan://p@8.8.8.8:443#a<br>trojan://p@127.0.0.1:443#b</div><time datetime="2026-12-16T10:00:00">'
        (date, text), = collect.posts(page)
        found = [collect.store(x, "telegram:x", date) for x in collect.LINK.findall(text) * 2]
        self.assertEqual((sum(found), Server.objects.count()), (1, 1))

    def test_chain_outbounds(self):
        for link in ("socks://127.0.0.1:11080#entry", "trojan://p@b.example:443#exit"): xray.add(link)
        ids = [Server.objects.get(name="entry").id, Server.objects.get(name="exit").id]
        entry, exit_ = xray.hops(ids)
        self.assertEqual((entry["tag"], exit_["tag"]), ("hop0", "proxy"))
        self.assertEqual(exit_["streamSettings"]["sockopt"]["dialerProxy"], "hop0")
        self.assertNotIn("sockopt", entry["streamSettings"])

    def test_bad_link(self):
        with self.assertRaises(ValueError):
            xray.parse("http://x.example:1")
