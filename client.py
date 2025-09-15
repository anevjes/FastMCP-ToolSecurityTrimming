"""
Example client for the Secure MCP Weather Server.
Demonstrates authentication flow and tool usage with different access levels.
"""

import asyncio
import logging
import json
from typing import Optional, Dict, Any
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.client.auth import BearerAuth

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class SecureMCPClient:
    """Client for interacting with the Secure MCP Weather Server."""
    # https://github.com/jlowin/fastmcp/issues/863
    def __init__(self, server_url: str = "http://localhost:8000", mcp_port: int = 9000, mcp_url: Optional[str] = None):
        """
        Initialize the secure MCP client.
        
        Args:
            server_url: Base URL of the HTTP server that serves auth endpoints (default http://localhost:8000)
            mcp_port: Port where the MCP server listens (default 9000). Used when `mcp_url` is not provided.
            mcp_url: Optional full MCP base URL (e.g. "http://localhost:9000/mcp/") to override host/port.
        """
        self.server_url = server_url

        # Build MCP URL: prefer explicit mcp_url, otherwise derive from server_url + mcp_port
        if mcp_url:
            self.mcp_url = mcp_url.rstrip('/') + '/'
        else:
            from urllib.parse import urlparse, urlunparse
            parsed = urlparse(server_url)
            scheme = parsed.scheme or 'http'
            host = parsed.hostname or 'localhost'
            netloc = f"{host}:{mcp_port}"
            mcp_base = urlunparse((scheme, netloc, '', '', '', ''))
            self.mcp_url = f"{mcp_base.rstrip('/')}/mcp/"

        self.access_token: Optional[str] = None
        self.refresh_token: Optional[str] = None
        self.client: Optional[Client] = None
    
    def authenticate_with_token(self, access_token: str, refresh_token: Optional[str] = None):
        """
        Authenticate using an existing access token.
        
        Args:
            access_token: Valid JWT access token
            refresh_token: Optional refresh token for token renewal
        """
        self.access_token = access_token
        self.refresh_token = refresh_token
        self._create_client()
    
    def authenticate_with_auth_code(self, auth_code: str) -> Dict[str, Any]:
        """
        Authenticate using a one-time auth code obtained from the login flow.
        
        Args:
            auth_code: One-time authorization code from /auth/callback
            
        Returns:
            Token information including access_token and refresh_token
        """
        import requests
        
        # Exchange auth code for tokens
        response = requests.post(
            f"{self.server_url}/auth/exchange",
            json={"auth_code": auth_code}
        )
        
        if response.status_code != 200:
            raise Exception(f"Token exchange failed: {response.text}")
        
        token_data = response.json()
        
        if "error" in token_data:
            raise Exception(f"Token exchange error: {token_data['error']}")
        
        self.access_token = token_data["access_token"]
        self.refresh_token = token_data.get("refresh_token")
        logging.debug(f"Obtained token data: {token_data}")

        
        self._create_client()
        
        return token_data
    
    def refresh_access_token(self) -> Dict[str, Any]:
        """
        Refresh the access token using the refresh token.
        
        Returns:
            New token information
        """
        if not self.refresh_token:
            raise Exception("No refresh token available")
        
        import requests
        
        response = requests.post(
            f"{self.server_url}/auth/refresh",
            json={"refresh_token": self.refresh_token}
        )
        
        if response.status_code != 200:
            raise Exception(f"Token refresh failed: {response.text}")
        
        token_data = response.json()
        
        if "error" in token_data:
            raise Exception(f"Token refresh error: {token_data['error']}")
        
        self.access_token = token_data["access_token"]
        self.refresh_token = token_data.get("refresh_token", self.refresh_token)
        
        self._create_client()
        
        return token_data
    
    def _create_client(self):
        """Create FastMCP client with authentication."""
        if not self.access_token:
            raise Exception("No access token available")

        # Ensure MCP URL is normalized (no duplicate slashes)
        base = self.mcp_url.rstrip('/') + '/'

        # Provide a proper BearerAuth instance to the transport (fastmcp expects an auth object,
        # not a raw token string). Avoid passing duplicate auth into Client to prevent
        # double-application or incorrect header formatting (see fastmcp#863).
        logging.debug(f"Creating MCP client with URL: {base}")
        logging.debug(f"Using access token: {self.access_token}... (length {len(self.access_token)})")
        transport = StreamableHttpTransport(
            base,
            auth=BearerAuth(self.access_token)
        )

        self.client = Client(transport)
    
    async def list_tools(self) -> list:
        """
        List available tools based on user permissions.
        
        Returns:
            List of available tools
        """
        print(self.client.__dict__)
        if not self.client:
            raise Exception("Client not authenticated")
        
        async with self.client:
            tools = await self.client.list_tools()
            return tools
    
    async def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Any:
        """
        Call a specific tool with given arguments.
        
        Args:
            tool_name: Name of the tool to call
            arguments: Tool arguments
            
        Returns:
            Tool execution result
        """
        if not self.client:
            raise Exception("Client not authenticated")
        
        async with self.client:
            result = await self.client.call_tool(tool_name, arguments)
            return result
    
    async def get_weather(self, location: str) -> str:
        """Get weather for a location (requires read access)."""
        return await self.call_tool("get_weather", {"location": location})
    
    async def set_weather_alert(self, location: str, alert_type: str, threshold: str) -> str:
        """Set weather alert (requires write access)."""
        return await self.call_tool("set_weather_alert", {
            "location": location,
            "alert_type": alert_type,
            "threshold": threshold
        })
    
    async def get_forecast(self, location: str, days: int = 3) -> str:
        """Get weather forecast (requires read access)."""
        return await self.call_tool("get_forecast", {"location": location, "days": days})
    
    async def get_weather_stats(self) -> str:
        """Get weather system stats (requires admin access)."""
        return await self.call_tool("get_weather_stats", {})
    
    async def clear_weather_data(self, location: str) -> str:
        """Clear weather data (requires delete access)."""
        return await self.call_tool("clear_weather_data", {"location": location})


# === Example Usage Functions ===

async def demonstrate_read_access(client: SecureMCPClient):
    """Demonstrate tools requiring read access."""
    print("\n=== Testing Read Access ===")
    
    try:
        # Get weather (read access)
        weather = await client.get_weather("New York")
        print(f"Weather: {weather}")
        
        # Get forecast (read access)
        forecast = await client.get_forecast("New York", 5)
        print(f"Forecast: {forecast}")
        
    except Exception as e:
        print(f"Read access test failed: {e}")


async def demonstrate_write_access(client: SecureMCPClient):
    """Demonstrate tools requiring write access."""
    print("\n=== Testing Write Access ===")
    
    try:
        # Set weather alert (write access)
        alert = await client.set_weather_alert("New York", "temperature", "30°C")
        print(f"Alert set: {alert}")
        
    except Exception as e:
        print(f"Write access test failed: {e}")


async def demonstrate_admin_access(client: SecureMCPClient):
    """Demonstrate tools requiring admin access."""
    print("\n=== Testing Admin Access ===")
    
    try:
        # Get weather stats (admin access)
        stats = await client.get_weather_stats()
        print(f"Stats: {stats}")
        
    except Exception as e:
        print(f"Admin access test failed: {e}")


async def demonstrate_delete_access(client: SecureMCPClient):
    """Demonstrate tools requiring delete access."""
    print("\n=== Testing Delete Access ===")
    
    try:
        # Clear weather data (delete access)
        result = await client.clear_weather_data("Test City")
        print(f"Delete result: {result}")
        
    except Exception as e:
        print(f"Delete access test failed: {e}")


async def main():
    """
    Main demonstration function.
    
    To use this client:
    1. Start the MCP server: python main.py
    2. Open browser to: http://localhost:8000/auth/login
    3. Login with your Azure AD account
    4. Copy the auth code from the callback page
    5. Run this script and paste the auth code when prompted
    """
    print("Secure MCP Client Demo")
    print("=" * 50)
    
    # Initialize client
    client = SecureMCPClient()
    
    # Get auth code from user
    print("\nTo authenticate:")
    print("1. Open: http://localhost:8000/auth/login")
    print("2. Login with your Azure AD account")
    print("3. Copy the auth code from the result page")
    print("4. Paste it below")
    
    auth_code = input("\nEnter auth code: ").strip()
    
    try:
        # Authenticate
        print("\nAuthenticating...")
        token_data = client.authenticate_with_auth_code(auth_code)
        print(f"Authentication successful! User: {token_data.get('user_info', {}).get('name', 'Unknown')}")
        
        # List available tools
        print("\n=== Available Tools ===")
        tools = await client.list_tools()
        
        if not tools:
            print("No tools available for this user (check your Azure AD App Role assignments)")
            return
        
        for tool in tools:
            print(f"- {tool.name}: {tool.description}")
        
        # Demonstrate different access levels
        await demonstrate_read_access(client)
        await demonstrate_write_access(client)
        await demonstrate_admin_access(client)
        await demonstrate_delete_access(client)
        
        print("\n=== Demo Complete ===")
        print("Tools shown depend on your Azure AD App Role assignments:")
        print("- Task.Read: get_weather, get_forecast")
        print("- Task.Write: get_weather, get_forecast, set_weather_alert")
        print("- Task.All: get_weather, get_forecast, set_weather_alert, get_weather_stats")
        print("- Admin: All tools including clear_weather_data")
        
    except Exception as e:
        print(f"Demo failed: {e}")


# === Manual Testing Functions ===

def test_with_token(access_token: str, refresh_token: Optional[str] = None):
    """
    Test client with an existing access token.
    
    Args:
        access_token: Valid JWT access token
        refresh_token: Optional refresh token
    """
    async def run_test():
        client = SecureMCPClient()
        client.authenticate_with_token(access_token, refresh_token)
        
        tools = await client.list_tools()
        print(f"Available tools: {[tool.name for tool in tools]}")
        
        # Test basic functionality
        if any(tool.name == "get_weather" for tool in tools):
            weather = await client.get_weather("London")
            print(f"Weather test: {weather}")
    
    asyncio.run(run_test())


if __name__ == "__main__":
    # Run the interactive demo
    asyncio.run(main())
