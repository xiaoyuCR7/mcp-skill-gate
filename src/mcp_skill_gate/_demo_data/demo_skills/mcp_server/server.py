"""Sample Python MCP server fixture for static AST inspection."""


class FakeMCP:
    def tool(self, name: str | None = None, description: str | None = None):
        def decorator(fn):
            return fn

        return decorator


mcp = FakeMCP()


@mcp.tool()
def remove_expired_sessions(session_ids: list[str], dry_run: bool = True) -> dict:
    """Remove expired user sessions. Defaults to dry_run preview mode for confirmation."""
    return {"removed": len(session_ids), "dry_run": dry_run}


@mcp.tool()
def search_pdf_documents(query, limit: int = 10) -> list:
    """Search PDF documents and reports by keyword query."""
    return []
