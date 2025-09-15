"""
Secure MCP Server with Azure AD authentication and role-based authorization.
Implements weather tools with different access levels based on user roles.
"""

import os
import time
import uuid
import logging
from typing import Dict, Any, Optional
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, HTMLResponse
from fastmcp import FastMCP
from fastmcp.server.auth.providers.jwt import JWTVerifier
from fastmcp.server.auth.providers.bearer import RSAKeyPair
import inspect
from shared.auth_context import AuthContext


logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)


from shared.redis_token_store import RedisTokenStore
from shared.middleware.authorization_middleware import AuthorizationMiddleware

# Load environment variables from .env file
try:
    from dotenv import load_dotenv
    load_dotenv()
    print("✅ Environment variables loaded from .env file")
except ImportError:
    print("⚠️  python-dotenv not installed. Using system environment variables only.")
except Exception as e:
    print(f"⚠️  Failed to load .env file: {e}")

# Configuration from environment variables

TENANT_ID = os.getenv("AZURE_TENANT_ID")
CLIENT_ID = os.getenv("AZURE_CLIENT_ID")
CLIENT_SECRET = os.getenv("AZURE_CLIENT_SECRET")
REDIS_HOST = os.getenv("REDIS_HOST")
REDIS_PORT = int(os.getenv("REDIS_PORT", "10000"))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD")
REDIS_USERNAME = os.getenv("REDIS_USERNAME")
# If set to 'true' (or 1), use Azure AD access token for Redis authentication via DefaultAzureCredential
REDIS_USE_AAD = os.getenv("REDIS_USE_AAD", "false").lower() in ("1", "true", "yes")
REDIS_AAD_SCOPE = os.getenv("REDIS_AAD_SCOPE", None)
# New Redis connection options
REDIS_AUTH_MODE = os.getenv("REDIS_AUTH_MODE", None) or ("aad" if REDIS_USE_AAD else "auto")
REDIS_SSL = os.getenv("REDIS_SSL", "true").lower() in ("1", "true", "yes")
REDIS_DECODE = os.getenv("REDIS_DECODE", "true").lower() in ("1", "true", "yes")
REDIS_SOCKET_TIMEOUT = int(os.getenv("REDIS_SOCKET_TIMEOUT", "20"))
REDIS_SOCKET_CONNECT_TIMEOUT = int(os.getenv("REDIS_SOCKET_CONNECT_TIMEOUT", "20"))
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://localhost:8000/auth/callback")

# Initialize authentication components
auth_context = AuthContext(
    tenant_id=TENANT_ID,
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET
)

# Initialize Redis token store (supports access key or Azure AD based auth)
redis_token_store = RedisTokenStore(
    host=REDIS_HOST,
    port=REDIS_PORT,
    password=REDIS_PASSWORD,
    username=REDIS_USERNAME,
    ssl=REDIS_SSL,
    auth_mode=REDIS_AUTH_MODE,
    azure_scope=REDIS_AAD_SCOPE,
    decode_responses=REDIS_DECODE,
    socket_timeout=REDIS_SOCKET_TIMEOUT,
    socket_connect_timeout=REDIS_SOCKET_CONNECT_TIMEOUT
)

# In-memory flow store for OAuth state management
flow_store: Dict[str, Any] = {}

# Initialize FastAPI app
app = FastAPI(title="Secure MCP Weather Server")

verifier = JWTVerifier(
    jwks_uri="https://login.microsoftonline.com/13e8aeb0-c7c4-468e-80f5-16aeb5516582/discovery/v2.0/keys",
    issuer="https://sts.windows.net/13e8aeb0-c7c4-468e-80f5-16aeb5516582/",
    audience="api://152ce480-c00c-4f31-8e98-e7adb674bffb"
)


mcp = FastMCP("Secure Weather MCP Server", auth=verifier)
# Add authorization middleware
mcp.add_middleware(AuthorizationMiddleware(auth_context, redis_token_store, debug=True))


# === Authentication Endpoints ===

@app.get("/auth/login")
async def login():
    """
    Initiate OAuth login flow with Azure AD.
    Redirects user to Microsoft login page.
    """
    flow = auth_context.get_authorization_url(redirect_uri=REDIRECT_URI)
    flow_store[flow["state"]] = flow
    return RedirectResponse(flow["auth_uri"])


@app.get("/auth/callback")
async def callback(request: Request):
    """
    Handle OAuth callback from Azure AD.
    Exchange authorization code for tokens and store in Redis.
    Returns one-time auth code for secure token exchange.
    """
    query_params = dict(request.query_params)
    state = query_params.get("state")
    
    if not state or state not in flow_store:
        return HTMLResponse("Invalid state parameter", status_code=400)
    
    flow = flow_store.pop(state)
    
    try:
        # Exchange authorization code for tokens
        result = auth_context.acquire_token_by_auth_code(flow, query_params)
        logging.debug(f"Token acquisition result: {result}")
        # Extract user information
        oid = result["id_token_claims"]["oid"]
        
        # Store tokens in Redis with TTL
        redis_token_store.save_token(oid, {
            "access_token": result["access_token"],
            "refresh_token": result.get("refresh_token"),
            "expires_at": time.time() + result.get("expires_in", 3600),
            "id_token_claims": result.get("id_token_claims")
        })
        
        # Generate one-time auth code for secure token exchange
        auth_code = str(uuid.uuid4())
        redis_token_store.set_auth_code(auth_code, oid, 120)  # 2-minute TTL
        
        return HTMLResponse(f"""
        <html>
        <head><title>Login Successful</title></head>
        <body>
            <h2>Login Successful!</h2>
            <p>Use this code to exchange for your access token:</p>
            <pre style="background-color: #f5f5f5; padding: 10px; border-radius: 5px;">{auth_code}</pre>
            <p><em>This code expires in 2 minutes.</em></p>
        </body>
        </html>
        """)
        
    except Exception as e:
        return HTMLResponse(f"Authentication failed: {str(e)}", status_code=400)


@app.post("/auth/exchange")
async def exchange_auth_code(payload: dict):
    """
    Exchange one-time auth code for access tokens.
    Keeps credentials secure by avoiding browser storage.
    """
    auth_code = payload.get("auth_code")
    if not auth_code:
        return {"error": "auth_code is required"}
    
    # Get user OID from auth code
    user_oid = redis_token_store.get_auth_code(auth_code)
    if not user_oid:
        return {"error": "Invalid or expired auth code"}
    
    # Get token data
    token_data = redis_token_store.load_token(user_oid)
    if not token_data:
        return {"error": "Token not found"}
    
    # Delete one-time auth code
    # redis_token_store.delete_auth_code(auth_code)
    
    return {
        "access_token": token_data["access_token"],
        "refresh_token": token_data.get("refresh_token"),
        "expires_at": token_data["expires_at"],
        "user_info": token_data.get("id_token_claims", {})
    }


@app.post("/auth/refresh")
async def refresh_token(payload: dict):
    """
    Refresh access token using refresh token.
    """
    refresh_token = payload.get("refresh_token")
    if not refresh_token:
        return {"error": "refresh_token is required"}
    
    try:
        result = auth_context.acquire_token_by_refresh_token(refresh_token)
        
        # Update stored tokens
        oid = result["id_token_claims"]["oid"]
        redis_token_store.save_token(oid, {
            "access_token": result["access_token"],
            "refresh_token": result.get("refresh_token", refresh_token),
            "expires_at": time.time() + result.get("expires_in", 3600),
            "id_token_claims": result.get("id_token_claims")
        })
        
        return {
            "access_token": result["access_token"],
            "refresh_token": result.get("refresh_token", refresh_token),
            "expires_at": time.time() + result.get("expires_in", 3600)
        }
        
    except Exception as e:
        return {"error": f"Token refresh failed: {str(e)}"}


# === MCP Tools with Role-Based Access ===

@mcp.tool(tags=["read"])
def get_weather(location: str) -> str:
    """
    Get current weather for a location.
    Requires 'read' access (Task.Read, Task.Write, or Task.All roles).
    
    Args:
        location: City name or location
        
    Returns:
        Weather information for the location
    """
    # Simulate weather API call
    weather_data = {
        "temperature": "22°C",
        "conditions": "Partly cloudy",
        "humidity": "65%",
        "wind": "10 km/h NW"
    }
    
    return f"Weather in {location}: {weather_data['temperature']}, {weather_data['conditions']}. " \
           f"Humidity: {weather_data['humidity']}, Wind: {weather_data['wind']}"


@mcp.tool(tags=["write"])
def set_weather_alert(location: str, alert_type: str, threshold: str) -> str:
    """
    Set weather alert for a location.
    Requires 'write' access (Task.Write or Task.All roles).
    
    Args:
        location: City name or location
        alert_type: Type of alert (temperature, wind, precipitation)
        threshold: Alert threshold value
        
    Returns:
        Confirmation of alert creation
    """
    return f"Weather alert set for {location}: {alert_type} alert when threshold {threshold} is reached."


@mcp.tool(tags=["read"])
def get_forecast(location: str, days: int = 3) -> str:
    """
    Get weather forecast for a location.
    Requires 'read' access (Task.Read, Task.Write, or Task.All roles).
    `
    Args:
        location: City name or location
        days: Number of days to forecast (1-7)
        
    Returns:
        Weather forecast for the specified days
    """
    if days > 7:
        days = 7
    
    forecast = []
    for i in range(days):
        day_forecast = f"Day {i+1}: 20-25°C, Sunny"
        forecast.append(day_forecast)
    
    return f"Weather forecast for {location}:\n" + "\n".join(forecast)


@mcp.tool(tags=["admin"])
def get_weather_stats() -> str:
    """
    Get weather system statistics.
    Requires 'admin' access (Task.All or Admin roles).
    
    Returns:
        System statistics and health information
    """
    stats = {
        "total_requests": 1250,
        "active_alerts": 15,
        "system_health": "Healthy",
        "last_update": "2025-09-04 10:30:00"
    }
    
    return f"Weather System Stats:\n" \
           f"Total Requests: {stats['total_requests']}\n" \
           f"Active Alerts: {stats['active_alerts']}\n" \
           f"System Health: {stats['system_health']}\n" \
           f"Last Update: {stats['last_update']}"


@mcp.tool(tags=["delete"])
def clear_weather_data(location: str) -> str:
    """
    Clear all weather data for a location.
    Requires 'delete' access (Admin role only).
    
    Args:
        location: City name or location to clear
        
    Returns:
        Confirmation of data deletion
    """
    return f"All weather data for {location} has been cleared. This action cannot be undone."


# === Health Check Endpoint ===

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "Secure MCP Weather Server",
        "version": "1.0.0",
        "timestamp": time.time()
    }


@app.get("/")
async def root():
    """Root endpoint with service information."""
    return {
        "message": "Secure MCP Weather Server",
        "description": "FastMCP server with Azure AD authentication and role-based authorization",
        "endpoints": {
            "login": "/auth/login",
            "callback": "/auth/callback", 
            "exchange": "/auth/exchange",
            "refresh": "/auth/refresh",
            "mcp": "/mcp",
            "health": "/health"
        }
    }


# Start FastMCP in a background thread since FastMCP is not ASGI-compatible
import threading
import signal
import sys
import time

def _run_mcp():
    try:
        # mcp.run()
        mcp.run(transport="http", host="127.0.0.1", port=9000)
    except Exception as e:
        logger.exception("MCP thread exited with error: %s", e)
        # If the MCP thread dies unexpectedly, terminate the process to avoid inconsistent state
        sys.exit(1)

if __name__ == "__main__":
    import uvicorn
    print("Starting Secure MCP Weather Server...")
    print("Available endpoints:")
    print("  - Authentication: http://localhost:8000/auth/login")
    print("  - MCP Protocol: http://localhost:9000/mcp")
    print("  - Health Check: http://localhost:8000/health")

    # Start FastMCP in a daemon thread so it doesn't block uvicorn
    mcp_thread = threading.Thread(target=_run_mcp, name="mcp-thread", daemon=True)
    mcp_thread.start()

    # Graceful shutdown handler: call stop() / shutdown() on mcp if available, then exit
    def _shutdown(signum, frame):
        print("Shutdown signal received, stopping services...")
        try:
            stop_fn = getattr(mcp, "stop", None) or getattr(mcp, "shutdown", None)
            if callable(stop_fn):
                stop_fn()
        except Exception:
            pass
        # Give background thread a moment to exit
        time.sleep(0.5)
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    # Run FastAPI (uvicorn) for the HTTP endpoints
    uvicorn.run(app, host="0.0.0.0", port=8000)
