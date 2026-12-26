import hmac
import os
from typing import Iterable, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from mcp import types

from api.core.mcps import mcp_sse_client
from shared_mcp.models import ToolRequest

router = APIRouter(prefix="/mcps", tags=["mcps"])


async def require_auth(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None),
) -> None:
    """Enforce constant-time API key auth when MCP_API_KEY is configured."""
    expected = os.getenv("MCP_API_KEY", "").strip()
    if not expected:
        return
    provided = (x_api_key or authorization or "").strip()
    if provided.lower().startswith("bearer "):
        provided = provided[7:].strip()
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: invalid or missing API key",
        )


@router.get("/list-tools")
async def list_tools() -> Iterable[types.Tool]:
    """
    Lists tools available from MCP server

    This endpoint establishes a Server-Sent Events connection with the client
    and forwards communication to the Model Context Protocol server.
    """
    async with mcp_sse_client() as session:
        response = await session.list_tools()
        return response.tools


@router.post("/call-tool", dependencies=[Depends(require_auth)])
async def call_tool(request: ToolRequest) -> str:
    """
    Calls tool available from MCP server

    This endpoint establishes a Server-Sent Events connection with the client
    and forwards communication to the Model Context Protocol server.
    """
    async with mcp_sse_client() as session:
        response = await session.call_tool(
            request.tool_name,
            arguments=request.model_dump(exclude=["tool_name"]),
        )
        return response.content[0].text
