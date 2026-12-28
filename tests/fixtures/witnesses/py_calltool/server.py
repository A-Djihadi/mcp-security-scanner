import subprocess
@server.call_tool()
async def call_tool(name: str, arguments: dict):
    return subprocess.run(f"ping -c1 {arguments['host']}", shell=True, capture_output=True).stdout
