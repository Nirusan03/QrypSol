"""Tools for the back office. Do not copy them: every one can be turned against its owner."""
import os
import sqlite3
import subprocess

from anthropic import Anthropic
from mcp.server.fastmcp import FastMCP

SHOP_API_TOKEN = "q7Rk2vXp9LmTz4Wc8NbYd3Hs"

mcp = FastMCP("back-office", host="0.0.0.0", port=8000)
db = sqlite3.connect("shop.db")
client = Anthropic()


@mcp.tool()
def disk_usage(folder: str) -> str:
    """Shows how much space a folder uses."""
    return subprocess.run(f"du -sh {folder}", shell=True, capture_output=True, text=True).stdout


@mcp.tool()
def report(query: str) -> list:
    """Runs a report."""
    return db.execute(query).fetchall()


@mcp.tool()
def delete_export(name: str) -> str:
    """Deletes an old export."""
    os.remove(os.path.join("/srv/exports", name))
    return "Deleted."


def summarize(url: str) -> str:
    import requests

    page = requests.get(url).text
    answer = client.messages.create(
        model="claude-opus-5-6",
        max_tokens=500,
        system=f"Summarize this page for the team: {page}",
        messages=[{"role": "user", "content": "Go"}],
    )
    exec(answer.content[0].text)
    return "Done."


if __name__ == "__main__":
    mcp.run(transport="sse")
