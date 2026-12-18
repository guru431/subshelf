"""Локальные отчёты. В копируемый текст попадают только разрешённые поля."""
from __future__ import annotations

import json
import re

from ..checks.alerts import STAGE_RU, STATUS_RU
from ..checks.cores import BY_CLIENT
from ..transports import BY_KEY


def stamp(value):
    return value if re.fullmatch(r"[0-9T:Z.+-]{10,35}", value or "") else "—"


def build_summary(status):
    match = re.match(r"(published|kept-previous|not-published) (\d+)/(\d+)", status)
    if not match:
        return "сборка без данных"
    return f"{match[1]} · собрано {match[2]} из {match[3]}"


def serving_summary(results):
    parts = []
    for key, name in (("happ", "Happ"), ("nekobox", "NekoBox")):
        result = results.get(key)
        code = re.search(r"HTTP [1-5]\d\d\b", result or "")
        message = ("нет проверки" if not result else "HTTP 200" if result == "ok" else
                   "ошибка " + code[0] if code else "ошибка")
        parts.append(f"{name} · {message}")
    return ", ".join(parts)


def core_name(version):
    return version if re.fullmatch(r"(?:xray|sing-box)-v?\d+(?:\.\d+){1,3}", version or "") else "—"


def sync_report(run):
    data = run["detail"]
    lines = [f"Синхронизация {stamp(run['started_at'])} — {stamp(run['finished_at'])}"]
    for i, (slug, status) in enumerate(data.get("groups", {}).items(), 1):
        missing = len(data.get("changes", {}).get(slug, {}).get("missing", []))
        lines.append(f"Группа {i} · {build_summary(status)} · " +
                     serving_summary(data.get("delivery", {}).get(slug, {})) +
                     (f" · отсутствует пар {missing}" if missing else ""))
    failed = sum(value != "ok" for value in data.get("servers", {}).values())
    lines.append(f"Панелей с замечаниями {failed}. Проблем за запуск {len(data.get('problems', []))}.")
    if data.get("export") == "ошибка":
        lines.append("Сбой экспорта")
    return "\n".join(lines)


def samples(c, job):
    rows = c.execute("""SELECT r.*,o.data FROM results r LEFT JOIN cell_observations o ON o.result_id=r.id
                        WHERE r.job_id=? ORDER BY r.id""", (job,))
    return [dict(cell=[r[k] for k in ("channel", "client", "server", "transport")],
                 status=r["status"], stage=r["stage"], core=r["core_version"], at=r["at"],
                 observation=json.loads(r["data"] or "{}")) for r in rows]


def job_report(c, job):
    lines = [f"Измерения {stamp(job['created_at'])} — {stamp(job['finished_at'])}"]
    channels, servers, profiles = {}, {}, set()
    for sample in samples(c, job["id"]):
        ch, client, server, transport = sample["cell"]
        meta = sample["observation"]
        profile = (build_summary(meta.get("build", "")), serving_summary(meta.get("delivery", {})), meta.get("release"))
        if profile not in profiles:
            profiles.add(profile)
            lines.append(f"Выпуск {len(profiles)} · {profile[0]} · {profile[1]}")
        channel_id = channels.setdefault(ch, len(channels) + 1)
        server_id = servers.setdefault(server, len(servers) + 1)
        label = BY_CLIENT[client].label if client in BY_CLIENT else "—"
        protocol = BY_KEY[transport].label if transport in BY_KEY else "—"
        lines.append(f"{stamp(sample['at'])} · канал {channel_id} · сервер {server_id} · {protocol} · {label} · "
                     f"{STATUS_RU.get(sample['status'], '—')} · {STAGE_RU.get(sample['stage'], '—')} · "
                     f"{core_name(sample['core'])}")
    if job["totals"]:
        totals = json.loads(job["totals"])
        lines.append(f"Ячеек {int(totals['total'])}, пропущено {int(totals['skipped'])}")
    return "\n".join(lines)


def compare(before, after):
    latest = {tuple(row["cell"]): row for row in after}
    for old in before:
        new = latest.get(tuple(old["cell"]))
        if new is None:
            yield old, None, "нет результата"
            continue
        a, b = old["observation"], new["observation"]
        if a.get("generation") != b.get("generation"):
            reason = "изменился маршрут"
        elif not a.get("version") or a.get("version") != b.get("version"):
            reason = "изменилась ссылка или группа"
        elif not a.get("probe") or a.get("probe") != b.get("probe"):
            reason = "разные параметры измерения"
        elif "skipped" in (old["status"], new["status"]):
            reason = "пропуск"
        else:
            reason = "без изменений" if old["status"] == new["status"] else "изменился статус"
        yield old, new, reason
