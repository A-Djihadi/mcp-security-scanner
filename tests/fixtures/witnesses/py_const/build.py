import subprocess
def norm(p):
    return p.strip()
def main():
    folder = norm("constant")
    subprocess.run(["git", "init", folder])
