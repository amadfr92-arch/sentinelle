"""Résumé lisible d'un « User-Agent » : « Chrome · Windows », « Robot Google », « Script curl »…"""
from __future__ import annotations

import re

ROBOTS = [  # (motif, nom) : du plus précis au plus général
    ("googlebot", "Google"), ("google-inspectiontool", "Google"), ("bingbot", "Bing"), ("applebot", "Apple"), ("duckduckbot", "DuckDuckGo"),
    ("yandex", "Yandex"), ("baiduspider", "Baidu"), ("ahrefsbot", "Ahrefs"), ("semrushbot", "Semrush"), ("mj12bot", "Majestic"),
    ("dotbot", "Moz"), ("petalbot", "Huawei"), ("gptbot", "OpenAI"), ("chatgpt", "OpenAI"), ("oai-searchbot", "OpenAI"),
    ("claudebot", "Anthropic"), ("claude-", "Anthropic"), ("perplexity", "Perplexity"), ("bytespider", "ByteDance"),
    ("facebookexternalhit", "Facebook"), ("meta-externalagent", "Meta"), ("twitterbot", "X"), ("linkedinbot", "LinkedIn"),
    ("slackbot", "Slack"), ("discordbot", "Discord"), ("telegrambot", "Telegram"), ("whatsapp", "WhatsApp"),
    ("censys", "Censys"), ("expanse", "Palo Alto"), ("internet-measurement", "Driftnet"), ("zgrab", "zgrab"), ("masscan", "masscan"),
    ("nmap", "Nmap"), ("nuclei", "Nuclei"), ("sentinelle", "Sentinelle"), ("uptimerobot", "UptimeRobot"), ("healthchecks", "Healthchecks"),
]
SCRIPTS = [("curl", "curl"), ("wget", "Wget"), ("python-requests", "Python"), ("python-urllib", "Python"), ("aiohttp", "Python"),
           ("httpx", "Python"), ("go-http-client", "Go"), ("okhttp", "Java"), ("java/", "Java"), ("node-fetch", "Node.js"),
           ("axios", "Node.js"), ("libwww-perl", "Perl"), ("php", "PHP"), ("postman", "Postman")]


def resume(ua: str | None) -> tuple[str, str]:
    """Renvoie (libellé, genre) ; genre : navigateur, robot, script ou inconnu."""
    if not ua or ua == "-":
        return "Sans navigateur", "inconnu"
    u = ua.lower()
    for motif, nom in ROBOTS:
        if motif in u:
            return f"Robot {nom}", "robot"
    for motif, nom in SCRIPTS:
        if u.startswith(motif) or f" {motif}" in u:
            return f"Script {nom}", "script"
    if "bot" in u or "crawler" in u or "spider" in u:
        m = re.search(r"([a-z0-9._-]*(?:bot|crawler|spider)[a-z0-9._-]*)", u)
        return f"Robot {m.group(1) if m else ''}".strip(), "robot"
    nav = ("Edge" if "edg/" in u else "Opera" if "opr/" in u else "Samsung" if "samsungbrowser" in u else "Firefox" if "firefox/" in u
           else "Chrome" if "chrome/" in u or "crios/" in u else "Safari" if "safari/" in u else None)
    os_ = ("iPhone" if "iphone" in u else "iPad" if "ipad" in u else "Android" if "android" in u else "Windows" if "windows" in u
           else "Mac" if "mac os x" in u else "Linux" if "linux" in u else None)
    if nav or os_:
        return " · ".join(x for x in (nav, os_) if x), "navigateur"
    return ua[:28] + ("…" if len(ua) > 28 else ""), "inconnu"
