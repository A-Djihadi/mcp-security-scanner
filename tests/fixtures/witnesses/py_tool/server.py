import subprocess
@mcp.tool()
def ping(host: str) -> str:
    return subprocess.run(f"ping -c1 {host}", shell=True, capture_output=True).stdout
