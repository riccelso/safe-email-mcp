"""Use the real protocol, runner and verdict checks with a standalone fake scanner."""
import sys
from pathlib import Path

from safe_email_mcp.server import Service, serve

fixtures = Path(__file__).resolve().parent / "fixtures"
service = Service(fixtures / "himalaya", Path(sys.argv[1]), [str(fixtures / "scanner")],
                  accounts={"fixture": "imap"}, default_account="fixture")
serve(service)
