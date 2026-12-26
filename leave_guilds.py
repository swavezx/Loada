#!/usr/bin/env python3
"""Leave every Discord guild except the IDs listed in KEEP_GUILD_IDS.

Account-token automation violates Discord's ToS; a ban is a real outcome on this account.
"""

from __future__ import annotations

import argparse
import time

import requests

API = "https://discord.com/api/v10"
DELAY_SECONDS = 1.0
MAX_RETRIES = 5

# ---------------------------------------------------------------------------
# CONFIG: fill these in before running.
# ---------------------------------------------------------------------------
# Your ACCOUNT token (not a bot token, no "Bot " prefix).
TOKEN = "DEIN_ACCOUNT_TOKEN_HIER"

# Guild IDs to keep, as strings.
KEEP_GUILD_IDS = {
    "1440703366761021640",
    "1162150095282774206",
    "1359193857581125823",
    "1585609915358257225",
    "1548698019376005141",
    "1134582946821570732",
    "1257616138712387634",
    "571943342468890644",
    "1121944274934714438",
    "1432089632601936004",
    "1131672471142158446",
    "1017054935457726515",
}


class DiscordError(RuntimeError):
    """Raised when the Discord API answers with an unexpected status."""


def build_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": token,
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Origin": "https://discord.com",
        "Referer": "https://discord.com/channels/@me",
    }


def request_with_retry(
    session: requests.Session, method: str, url: str, **kwargs: object
) -> requests.Response:
    response = session.request(method, url, timeout=30, **kwargs)
    for _ in range(MAX_RETRIES):
        if response.status_code != 429:
            return response
        try:
            payload = response.json()
            retry_after = (
                float(payload.get("retry_after", 1.0))
                if isinstance(payload, dict)
                else 1.0
            )
        except (ValueError, TypeError):
            retry_after = 1.0
        wait = max(retry_after, 0.5) + 0.25
        print(f"  rate limited, waiting {wait:.2f}s ...")
        time.sleep(wait)
        response = session.request(method, url, timeout=30, **kwargs)
    return response


def get_me(session: requests.Session) -> dict:
    response = request_with_retry(session, "GET", f"{API}/users/@me")
    if response.status_code == 401:
        raise DiscordError(
            "token rejected (HTTP 401). Check that TOKEN is a current account token."
        )
    if response.status_code != 200:
        raise DiscordError(
            f"GET /users/@me -> HTTP {response.status_code}: {response.text[:200]}"
        )
    return response.json()


def fetch_guilds(session: requests.Session) -> list[dict]:
    guilds: list[dict] = []
    after: str | None = None
    while True:
        params: dict[str, object] = {"limit": 200}
        if after is not None:
            params["after"] = after
        response = request_with_retry(
            session, "GET", f"{API}/users/@me/guilds", params=params
        )
        if response.status_code != 200:
            raise DiscordError(
                "GET /users/@me/guilds -> "
                f"HTTP {response.status_code}: {response.text[:200]}"
            )
        page = response.json()
        if not isinstance(page, list) or not page:
            break
        guilds.extend(page)
        if len(page) < 200:
            break
        after = str(page[-1]["id"])
    return guilds


def leave_guild(session: requests.Session, guild_id: str) -> str | None:
    response = request_with_retry(
        session,
        "DELETE",
        f"{API}/users/@me/guilds/{guild_id}",
        json={"lurking": False},
    )
    if response.status_code == 204:
        return None
    detail = response.text.strip().replace("\n", " ")[:200]
    if not detail:
        detail = f"HTTP {response.status_code}"
    return f"HTTP {response.status_code}: {detail}"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Leave all Discord guilds except the IDs in KEEP_GUILD_IDS."
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="list what would be left, change nothing"
    )
    parser.add_argument(
        "--yes", action="store_true", help="skip the confirmation prompt"
    )
    args = parser.parse_args()

    token = TOKEN.strip()
    if not token or token == "DEIN_ACCOUNT_TOKEN_HIER":
        print("Set TOKEN at the top of the script to your account token (no 'Bot ' prefix).")
        return 2
    if token.lower().startswith("bot "):
        print("That is a bot token. This script needs your account token, without the 'Bot ' prefix.")
        return 2

    keep = {gid.strip() for gid in KEEP_GUILD_IDS if gid.strip()}
    invalid = sorted(gid for gid in keep if not gid.isdigit())
    if invalid:
        print(f"KEEP_GUILD_IDS must contain only numeric guild IDs; got: {invalid}")
        return 2
    if not keep:
        print("KEEP_GUILD_IDS is empty. Put at least one guild ID in it so this does not leave everything.")
        return 2

    session = requests.Session()
    session.headers.update(build_headers(token))

    try:
        me = get_me(session)
        guilds = fetch_guilds(session)
    except DiscordError as exc:
        print(f"error: {exc}")
        return 1
    except requests.RequestException as exc:
        print(f"network error: {exc}")
        return 1

    keep_guilds = [g for g in guilds if str(g["id"]) in keep]
    leave_list = [g for g in guilds if str(g["id"]) not in keep]

    print(f"Logged in as {me.get('username')} ({me.get('id')})")
    print(
        f"Guilds found: {len(guilds)} | keeping: {len(keep_guilds)} | "
        f"leaving: {len(leave_list)}"
    )
    for guild in keep_guilds:
        print(f"  keep   {guild.get('name')} ({guild['id']})")
    for guild in leave_list:
        print(f"  leave  {guild.get('name')} ({guild['id']})")

    missing = keep - {str(g["id"]) for g in guilds}
    if missing:
        print(f"Note: these kept IDs are not in your guild list: {sorted(missing)}")

    if not leave_list:
        print("Nothing to leave.")
        return 0
    if args.dry_run:
        print("Dry run, nothing changed.")
        return 0
    if not args.yes:
        answer = input(
            f"Leave {len(leave_list)} guild(s)? Type YES to continue: "
        ).strip()
        if answer != "YES":
            print("Aborted, nothing changed.")
            return 0

    left = 0
    failed: list[tuple[str, str, str]] = []
    total = len(leave_list)
    for index, guild in enumerate(leave_list, start=1):
        guild_id = str(guild["id"])
        name = str(guild.get("name") or guild_id)
        try:
            error = leave_guild(session, guild_id)
        except requests.RequestException as exc:
            error = f"network error: {exc}"
        if error is None:
            left += 1
            print(f"[{index}/{total}] left   {name} ({guild_id})")
        else:
            failed.append((guild_id, name, error))
            print(f"[{index}/{total}] FAILED {name} ({guild_id}) -> {error}")
        if index < total:
            time.sleep(DELAY_SECONDS)

    session.close()
    print(f"Done. Left {left}/{total}; failed {len(failed)}.")
    for guild_id, name, error in failed:
        print(f"  failed {name} ({guild_id}): {error}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
