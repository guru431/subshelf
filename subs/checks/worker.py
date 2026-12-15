"""Исполнитель очереди: поток на канал, ячейки канала строго по очереди, пауза после заморозки.

Пауза — в базе (таблица pauses, пара «канал + сервер»), а не в потоке: пока сервер «остывает», канал проверяет другие серверы.
Так один проблемный сервер не задерживает выполнение проверок других серверов на том же канале."""
from __future__ import annotations

import threading
import time
import json
import traceback
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

from .. import db as sdb
from . import alerts, jobs, parse, reach, settings
from . import channels as chan
from . import db as cdb
from . import names as nm
from .cores import BY_CLIENT, IGNORED, supports
from .names import NameResult
from .runner import CellResult, run_cell

MAX_CHANNELS = 5
COOLDOWN = 600.0      # заморозка ТСПУ держится 5–10 минут
FLUSH_RETRY = 300.0   # письмо не ушло — повтор через 5 минут
FLUSH_AGE = 1800.0    # затяжной прогон (канал занят часами) не держит письмо дольше 30 минут


def _start_thread(fn: Callable[[], None]):
    t = threading.Thread(target=fn, daemon=True)
    t.start()
    return t


class Worker:
    def __init__(self, cconn, sconn, ex, public_base: str, status_dir: Path, now, *,
                 clock=time.monotonic, sleep=time.sleep, send=alerts.send_mail, start_thread=None,
                 net_probe=reach.tls_probe, cell_runner=run_cell,
                 dpi_runner=nm.run_dpi, target_runner=nm.run_target, resolve=nm.resolve_ipv4):
        self.cconn, self.sconn, self.ex = cconn, sconn, ex
        self.public_base, self.status_dir, self.now = public_base, status_dir, now
        self.clock, self.sleep, self.send = clock, sleep, send
        self.start_thread = start_thread or _start_thread
        self.net_probe, self.cell_runner = net_probe, cell_runner
        self.dpi_runner, self.target_runner, self.resolve = dpi_runner, target_runner, resolve
        self.active: dict[str, object] = {}
        self.flush_after = 0.0
        self.mail_initialized = False
        self.heartbeat_after = 0.0

    # --- цикл -----------------------------------------------------------------

    def run_forever(self, interval: float = 2.0) -> None:
        c = self.cconn()
        try:
            cdb.requeue_running(c)          # задание, оборванное перезапуском, — снова в очередь
        finally:
            c.close()
        while True:
            try:
                self.tick()
            except Exception:
                traceback.print_exc()
            self.sleep(interval)

    def tick(self) -> None:
        if self.clock() >= self.heartbeat_after:
            self.status_dir.mkdir(parents=True, exist_ok=True)
            (self.status_dir / "worker.stamp").write_text(self.now() + "\n", encoding="utf-8")
            binaries = {name: path.name for name, path in getattr(self.ex, "binaries", {}).items()}
            (self.status_dir / "worker-cores.json").write_text(json.dumps(binaries), encoding="utf-8")
            self.heartbeat_after = self.clock() + 30.0
        self.active = {n: t for n, t in self.active.items() if t.is_alive()}
        c = self.cconn()
        try:
            errors = cdb.worker_errors(c)
            retry_before = (datetime.fromisoformat(self.now()) - timedelta(seconds=30)).isoformat()
            for name in cdb.channels_with_work(c, self.now()):
                if (name not in self.active and len(self.active) < MAX_CHANNELS
                        and errors.get(name, {}).get("at", "") <= retry_before):
                    self.active[name] = self.start_thread(lambda n=name: self.run_channel(n))
            cdb.close_finished_jobs(c, self.now())
            cdb.close_finished_name_tests(c, self.now())
            if not self.active or self._overdue(c):   # волна прогонов закончилась — одно письмо на всё
                self._flush(c)
        finally:
            c.close()

    def _overdue(self, c) -> bool:
        notes = cdb.pending_notes(c)
        if not notes:
            return False
        oldest = min(datetime.fromisoformat(n.at) for n in notes)
        return (datetime.fromisoformat(self.now()) - oldest).total_seconds() >= FLUSH_AGE

    def _flush(self, c) -> None:
        if self.clock() < self.flush_after:
            return
        s = self.sconn()
        try:
            to = settings.get(s, "check_mail_to").strip()
            stamp = self.now()
            if to and not self.mail_initialized:
                self._initial_digest(c, stamp, jobs.versions(s))
            self.mail_initialized = bool(to)
            alerts.flush(c, self.send, to, settings.get(s, "check_dashboard_url"), stamp, jobs.versions(s))
        except Exception as error:
            traceback.print_exc()
            retry = (datetime.fromisoformat(self.now()) + timedelta(seconds=FLUSH_RETRY)).isoformat()
            reason = "Не найдена почтовая программа" if isinstance(error, FileNotFoundError) else type(error).__name__
            with c:
                c.execute("UPDATE mail_status SET failed_at=?, reason=?, retry_at=?", (self.now(), reason, retry))
            self.flush_after = self.clock() + FLUSH_RETRY
        finally:
            s.close()

    def _initial_digest(self, c, stamp: str, versions=None) -> None:
        states, runs = cdb.states(c, versions), cdb.last_channel_runs(c)
        deadline = (datetime.fromisoformat(stamp) - timedelta(days=2)).isoformat()
        for ch in cdb.list_channels(c, enabled_only=True):
            run = runs.get(ch.name)
            if run is None or run["at"] < deadline or ch.alerts_off:
                continue
            done = []
            if run["egress_ok"]:
                for cell, state in states.items():
                    if cell[0] != ch.name or state["last_at"] < deadline or state["status"] not in {"fail", "degraded"}:
                        continue
                    result = cdb.get_result(c, state["last_result"]) if state["last_result"] else None
                    if result:
                        done.append(alerts.Done(cell, CellResult(state["status"], result["stage"], detail=result["detail"]),
                                                "schedule", "", state["status"], observed_at=state["since"]))
            alerts.evaluate_run(c, ch, bool(run["egress_ok"]), run["detail"], done, stamp, initial=True, versions=versions)

    # --- канал ----------------------------------------------------------------

    def run_channel(self, name: str) -> None:
        c, s = self.cconn(), self.sconn()
        try:
            ch = cdb.get_channel(c, name)
            while True:
                if ch is None or not ch.enabled:     # удалён или выключен — стоящие ячейки не добираем
                    cdb.abandon(c, name)
                    return
                ch = cdb.validate_channel(ch)
                taken = cdb.take_cells(c, name, self.now(), claim=False)
                if taken:
                    self._run_taken(c, s, ch, taken)
                    cdb.clear_worker_error(c, name)
                    self._stamp(ch.klass)            # после каждого пакета: долгий прогон не выглядит остановкой
                else:                                # тест имён — после обычных ячеек, по серверу за пакет
                    named = cdb.take_name_cells(c, name, self.now())
                    if named:
                        self._run_names(c, s, ch, named)
                        cdb.clear_worker_error(c, name)
                    break                            # слот — следующему: tick вернёт канал, обычные каналы первыми
                ch = cdb.get_channel(c, name)    # флаги broken/mass/alerts_on могли смениться
        except Exception as error:
            traceback.print_exc()
            cdb.requeue_failed_channel(c, name, self.now(), f"{type(error).__name__}: {error}")
        finally:
            c.close()
            s.close()

    def _run_taken(self, c, s, ch, taken: list[cdb.TakenCell]) -> None:
        probe = settings.probe(s)
        slug = settings.get(s, "check_group")
        group = sdb.get_group(s, slug)
        allowed = set(jobs.enabled_servers(s, group)) if group is not None else set()
        versions = jobs.versions(s, group)
        active = []
        for t in taken:
            if t.payload is None or t.payload < jobs.payload_bytes(probe):
                if cdb.start_cell(c, t):
                    cdb.finish_cell(c, t.id, skipped=True, reason="подтвердите новый объём проверки")
            elif (t.cell[2] in allowed and t.cell[3] in group.transports and t.generation == ch.generation
                    and t.version == versions.get(t.cell[2:])):
                active.append(t)
            elif cdb.start_cell(c, t):
                cdb.finish_cell(c, t.id, skipped=True, reason="изменились группа, ссылка или маршрут")
        if not active:
            return
        taken = active
        release = sdb.release(s, group)["version"]
        delivery = sdb.serving_codes(s, group, self.public_base)
        egress = chan.check_egress(self.ex.curl, ch.kind, ch.address, ch.expect)
        if not egress.ok and (not egress.ip or (ch.expect.startswith("asn:") and not egress.asn)):
            self.sleep(probe.reply_retry_delay)  # один краткий сбой не прерывает весь прогон канала
            egress = chan.check_egress(self.ex.curl, ch.kind, ch.address, ch.expect)
        links: dict[str, dict] = {}
        subs_status: dict[str, str] = {}
        if egress.ok:
            url = f"{self.public_base}/{group.token}"
            domains = parse.domain_index(x for x in sdb.list_servers(s) if x.name in allowed)
            for client in dict.fromkeys(t.cell[1] for t in taken):
                links[client], subs_status[client] = self._links(s, ch, client, url, domains)
                if links[client] is None:
                    continue
                expected = s.execute("SELECT server, transport, digest, nb_digest FROM publication_links WHERE slug=?",
                                     (group.slug,))
                for row in expected:
                    pair = row["server"], row["transport"]
                    spec = links[client].get(pair)
                    if spec and sdb.fingerprint(spec.key()) != row["nb_digest" if client == "nekobox" else "digest"]:
                        links[client][pair] = None
        cdb.save_channel_run(c, ch.name, egress.ok, egress.ip, egress.asn, egress.org, egress.detail,
                             subs_status, self.now(), generation=ch.generation, release=release)
        done: list[alerts.Done] = []
        observed = dict(group=group.slug, instance=group.instance, release=release, publication=group.published_at,
                        egress=egress.ok, generation=ch.generation, probe=sdb.fingerprint(repr(probe)),
                        build=group.status, delivery=delivery)
        if not egress.ok:
            for t in taken:
                if cdb.start_cell(c, t):
                    self._record(c, t, CellResult("skipped", "channel", detail=egress.detail), done, observed)
        else:
            self._run_servers(c, s, ch, probe, taken, links, subs_status, done, observed)
        if versions != jobs.versions(s):
            return
        alerts.evaluate_run(c, ch, egress.ok, egress.detail, done, self.now(),
                            configured=bool(settings.get(s, "check_mail_to").strip()), versions=versions,
                            recoveries=settings.get(s, "check_recoveries") == "1")

    def _links(self, s, ch, client: str, url: str, domains: dict[str, str]):
        """Подписка через канал с User-Agent клиента; не вышло — напрямую (серверы проверяются всё равно)."""
        ua = settings.get(s, f"check_ua_{client}")
        body, err = chan.fetch_subscription(self.ex.curl, ch.kind, ch.address, url, ua)
        status = "ok" if body else f"через канал не скачалась: {err}"
        if body is None and ch.kind != "direct":
            body, err = chan.fetch_subscription(self.ex.curl, "direct", "", url, ua)
            if body is None:
                status += f"; напрямую тоже: {err}"
            else:
                status += " · файл получен напрямую"
        if body is None:
            return None, status
        try:
            lines = parse.split_subscription(body)
        except ValueError as e:
            return None, f"{status}; ошибка разбора: {e}"
        specs = {}
        parsed = False
        for line in lines:
            try:
                spec = parse.parse_vless(line)
            except ValueError:
                continue
            parsed = True
            ident = parse.identify(spec, domains)
            if ident:
                specs[ident] = spec
        if not parsed:
            return None, f"{status}; ошибка разбора: нет строк VLESS"
        return specs, status

    def _run_servers(self, c, s, ch, probe, taken, links, subs_status, done, observed) -> None:
        by_server: dict[str, list] = {}
        for t in taken:
            by_server.setdefault(t.cell[2], []).append(t)
        for server, items in by_server.items():
            frozen = self._run_server(c, s, ch, probe, server, items, links, subs_status, done, observed)
            if frozen:
                until = datetime.fromisoformat(self.now()) + timedelta(seconds=COOLDOWN)
                cdb.defer_server(c, ch.name, server, [], until.isoformat(timespec="seconds"))

    def _run_server(self, c, s, ch, probe, server, items, links, subs_status, done, observed) -> bool:
        network = {}                             # общая проба клиентов на одном адресе и порту
        marks, now = cdb.list_marks(c), self.now()
        for t in items:
            if not cdb.start_cell(c, t):
                continue
            if jobs.versions(s).get(t.cell[2:]) != t.version:
                cdb.finish_cell(c, t.id, skipped=True, reason="группа отключена или ссылка изменилась")
                continue
            try:
                res = self._run_cell(ch, probe, server, t, links, subs_status, network)
            except Exception as e:               # ошибка кода в одной ячейке не снимает весь пакет канала
                traceback.print_exc()
                res = CellResult("fail", "core", detail=f"внутренняя ошибка: {type(e).__name__}: {e}")
            self._record(c, t, res, done, dict(observed, subscription=subs_status[t.cell[1]],
                                              has_link=None if links[t.cell[1]] is None else
                                              (server, t.cell[3]) in links[t.cell[1]]))
            # заморозка под отметкой (заглушить / блокирует провайдер) — известная, паузы не стоит: TLS uk01
            # замерзает каждый раз, и пауза на ячейку растягивала сервер на часы
            if res.frozen and not (cdb.active_mark(marks, t.cell, "mute", now)
                                   or cdb.active_mark(marks, t.cell, "block", now)):
                return True
        return False

    def _run_cell(self, ch, probe, server, t, links, subs_status, network):
        _, client_key, _, transport = t.cell
        client = BY_CLIENT[client_key]
        if links.get(client_key) is None:
            detail = subs_status[client_key]
            return CellResult("fail", "parse" if "ошибка разбора" in detail else "download", detail=detail)
        spec = links[client_key].get((server, transport))
        if spec is None:
            if (server, transport) in links[client_key]:
                return CellResult("fail", "version", detail="полученная ссылка отличается от опубликованной")
            why = subs_status.get(client_key, "")
            return CellResult("fail", "link",
                              detail="ссылки нет в подписке" + (f" ({why})" if why not in ("", "ok") else ""))
        if not supports(client, spec):
            return CellResult("unsupported", params=spec.shown(IGNORED[client.core]),
                              core_version=self.ex.version(client.core))
        target = (spec.host, spec.port)
        if target not in network:
            net = self.net_probe(ch.kind, ch.address, spec.host, spec.port)
            if not net.ok:                       # один таймаут (4G) — ещё не отказ: повтор, как у «ответа»
                self.sleep(probe.reply_retry_delay)
                net = self.net_probe(ch.kind, ch.address, spec.host, spec.port)
            network[target] = net
        net = network[target]
        if not net.ok:
            return CellResult("fail", "net", {"net": round(net.seconds, 2)}, net.detail,
                              spec.shown(IGNORED[client.core]))
        return self.cell_runner(self.ex, probe, client, spec, ch.kind, ch.address)

    def _record(self, c, t: cdb.TakenCell, res: CellResult, done: list, observation=None) -> None:
        now = self.now()
        if not res.core_version:
            res.core_version = self.ex.version(BY_CLIENT[t.cell[1]].core)
        with c:
            c.execute("BEGIN IMMEDIATE")
            if not c.execute("SELECT 1 FROM job_cells WHERE id=? AND state='running'", (t.id,)).fetchone():
                return
            result_id = cdb.save_result(c, t.job_id, t.reason, t.cell, res, now,
                                        observation=dict(observation or {}, version=t.version))
            current = cdb.get_channel(c, t.cell[0])
            old = None
            if current and current.generation == t.generation:
                old = alerts.update_state(c, t.cell, res, result_id, t.reason, t.description, now,
                                          version=t.version)
            cdb.finish_cell(c, t.id, skipped=res.status == "skipped")
        if old is not None:
            done.append(alerts.Done(t.cell, res, t.reason, t.description, old))

    def _stamp(self, klass: str) -> None:
        self.status_dir.mkdir(parents=True, exist_ok=True)
        (self.status_dir / f"checks-{klass}.stamp").write_text(self.now() + "\n", encoding="utf-8")

    # --- проверка имён для Reality (spec 2026-10-07) --------------------------

    def _finish_name(self, c, cell: cdb.NameCell, res: NameResult) -> None:
        cdb.finish_name_cell(c, cell.id, res.status, res.detail, res.timings, self.now())

    def _run_names(self, c, s, ch, named: list[cdb.NameCell]) -> None:
        """Пакет — ячейки одного сервера. Результаты — только в name_cells: матрица и письма их не видят."""
        for cell in named:
            if cell.generation != ch.generation:
                self._finish_name(c, cell, NameResult("skipped", "маршрут изменился, пересчитайте повтор"))
        named = [cell for cell in named if cell.generation == ch.generation]
        if not named:
            return
        server = named[0].server
        target = sdb.get_server(s, server)
        current = []
        for cell in named:
            if target and target.revision == cell.revision:
                current.append(cell)
            else:
                self._finish_name(c, cell, NameResult("skipped", "цель сервера изменилась, пересчитайте тест"))
        named = current
        if not named:
            return
        group = sdb.get_group(s, settings.get(s, "check_group"))
        if group is None or server not in jobs.enabled_servers(s, group):
            for cell in named:
                self._finish_name(c, cell, NameResult("skipped", "сервер исключён из активной группы проверок"))
            return
        egress = chan.check_egress(self.ex.curl, ch.kind, ch.address, ch.expect)
        if not egress.ok and (not egress.ip or (ch.expect.startswith("asn:") and not egress.asn)):
            self.sleep(settings.probe(s).reply_retry_delay)
            egress = chan.check_egress(self.ex.curl, ch.kind, ch.address, ch.expect)
        if not egress.ok:
            for x in named:
                self._finish_name(c, x, NameResult("skipped", f"канал: {egress.detail}"))
            return
        targets = [x for x in named if x.part == "target"]
        if targets:
            current = cdb.get_channel(c, ch.name)
            if (current and current.enabled and current.kind == "direct" and current.klass == "wired"
                    and current.generation == ch.generation):
                self._run_targets(c, s, ch, server, targets)
            else:
                for target in targets:
                    self._finish_name(c, target, NameResult("skipped", "нет прямого проводного канала"))
        dpi = [x for x in named if x.part == "dpi"]
        configured = sdb.get_server(s, server)
        domain = configured.domain if configured else ""
        ip = self.resolve(domain) if domain and dpi else None
        if ip is None and dpi and configured:
            domain = reach.published_host(configured, [k for n, k in group.pairs if n == server])
            ip = self.resolve(domain) if domain else None
        broken = self._control_path(c, s, ch, server, ip) if ip else ""
        for i, x in enumerate(dpi):
            current = cdb.get_channel(c, ch.name)
            if not current or not current.enabled or current.generation != x.generation:
                res = NameResult("skipped", "канал выключен или маршрут изменился")
            elif sdb.get_server(s, server).revision != x.revision:
                res = NameResult("skipped", "цель сервера изменилась")
            elif ip is None:
                res = NameResult("skipped", f"адрес сервера {server} не определился ({domain or 'нет домена'})")
            elif broken:
                res = NameResult("skipped", broken)
            else:
                try:
                    res = self.dpi_runner(self.ex.curl, ch.kind, ch.address, x.name, ip)
                except Exception as e:           # ошибка кода в одной ячейке не снимает пакет
                    traceback.print_exc()
                    res = NameResult("skipped", f"внутренняя ошибка: {type(e).__name__}: {e}")
            self._finish_name(c, x, res)
            if res.status == "frozen":           # пара «канал + сервер» в заморозке — остаток после паузы
                until = datetime.fromisoformat(self.now()) + timedelta(seconds=COOLDOWN)
                cdb.defer_name_cells(c, ch.name, server, [y.id for y in dpi[i + 1:]],
                                     until.isoformat(timespec="seconds"))
                return

    def _control_path(self, c, s, ch, server: str, ip: str) -> str:
        """Тот же DPI-прогон с нейтральным именем. Не прошёл — путь до сервера (адрес закрыт, сервер лежит, ТСПУ
        режет его TLS) виноват за все имена сразу: «—» с причиной, а не «не годится». "" — путь в порядке."""
        res = self._control(ch, ip)
        if res.status in ("blocked", "reset"):                # LTE переподключается — повтор, как у выхода
            self.sleep(settings.probe(s).reply_retry_delay)
            res = self._control(ch, ip)
        if res.status == "ok":
            return ""
        if res.status == "frozen":                             # пара в заморозке — обычные ячейки тоже ждут
            until = datetime.fromisoformat(self.now()) + timedelta(seconds=COOLDOWN)
            cdb.defer_name_cells(c, ch.name, server, [], until.isoformat(timespec="seconds"))
        return f"контроль пути ({nm.CONTROL_NAME}) не прошёл: {res.detail}"

    def _control(self, ch, ip: str) -> NameResult:
        try:
            return self.dpi_runner(self.ex.curl, ch.kind, ch.address, nm.CONTROL_NAME, ip)
        except Exception as e:
            traceback.print_exc()
            return NameResult("skipped", f"внутренняя ошибка: {type(e).__name__}: {e}")

    def _run_targets(self, c, s, ch, server: str, cells: list[cdb.NameCell]) -> None:
        group = sdb.get_group(s, settings.get(s, "check_group"))
        specs, why = {}, "группа проверок не найдена"
        if group is not None:
            domains = parse.domain_index(x for x in sdb.list_servers(s) if x.name in group.servers and x.enabled)
            specs, why = self._links(s, ch, "happ", f"{self.public_base}/{group.token}", domains)
        key, spec = nm.pick_transport(specs or {}, cdb.states(c, jobs.versions(s)), ch.name, server)
        if sdb.get_server(s, server).revision != cells[0].revision:
            for x in cells:
                self._finish_name(c, x, NameResult("skipped", "цель сервера изменилась"))
            return
        if spec is None:
            text = f"нет ссылки {server} в подписке" + (f" ({why})" if why != "ok" else "")
            for x in cells:
                self._finish_name(c, x, NameResult("skipped", text))
            return
        try:
            results = self.target_runner(self.ex, spec, ch.kind, ch.address, [x.name for x in cells],
                                         settings.probe(s).reply_url)
        except Exception as e:
            traceback.print_exc()
            results = {x.name: NameResult("skipped", f"внутренняя ошибка: {type(e).__name__}: {e}") for x in cells}
        for x in cells:
            r = results[x.name]
            self._finish_name(c, x, NameResult(r.status, f"{r.detail} (через {key})", r.timings))
