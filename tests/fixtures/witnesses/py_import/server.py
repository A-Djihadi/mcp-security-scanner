from subprocess import run
@mcp.tool()
def ping(host: str) -> str:
    return run(f"ping -c1 {host}", shell=True, capture_output=True).stdout
