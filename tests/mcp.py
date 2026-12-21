"""Exercise both transports with no management credentials or network writes."""
import json
import os
import secrets
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

binary = sys.argv[1] if len(sys.argv) > 1 else "target/debug/zictl"
env = {k:v for k,v in os.environ.items() if not k.startswith(("ZITADEL_", "ZICTL_"))}
tmp = tempfile.TemporaryDirectory()
env.update(XDG_CONFIG_HOME=tmp.name, XDG_STATE_HOME=tmp.name)
env["ZITADEL_ISSUER"] = "https://example.invalid"
env["ZICTL_MCP_TOKEN"] = secrets.token_urlsafe(32)
version = "2025-11-25"
def message(method, args, num=1):
    msg = {"jsonrpc":"2.0", "method":method, "params":args}
    if num:
        msg["id"] = num
    return json.dumps(msg).encode()
init = message("initialize", {"protocolVersion":version,"capabilities":{},"clientInfo":{"name":"test","version":"1"}})
ready = message("notifications/initialized", {}, 0)
listing = message("tools/list", {}, 2)
call = message("tools/call", {"name":"project_create","arguments":{"name":"Smoke"}}, 3)
invalid = message("tools/call", {"name":"issuer_show","arguments":{"issuer":"https://bad.invalid"}}, 4)

def stdio(*args):
    web_args = {"name":"Test","project_id":"123","redirect_uri":"https://example.org/login","secret_out":"../escape"}
    traversal = message("tools/call", {"name":"app_create_web","arguments":web_args}, 5)
    web_args["secret_out"] = "private-label"
    web = message("tools/call", {"name":"app_create_web","arguments":web_args}, 6)
    result = subprocess.run([binary, "--org-id","123","mcp",*args],env=env,timeout=12,
                            input=b"\n".join([init,ready,listing,call,invalid,traversal,web])+b"\n",capture_output=True,check=True)
    output = {m["id"]:m for m in map(json.loads,result.stdout.splitlines())}
    assert output[1]["result"]["serverInfo"]["name"]=="zictl"
    tools = {t["name"] for t in output[2]["result"]["tools"]}
    assert "project_list" in tools
    assert ("app_create_web" in tools) == ("--admin" in args)
    if "--admin" in args:
        assert "error" in output[5] and "alphanumeric" in str(output[5])
        assert output[6]["result"]["isError"] and "ZITADEL_TOKEN" in str(output[6])
        assert len(tools) == 27
        assert {"org_create","user_deactivate","assignment_revoke","grant_create"} <= tools
    assert ("project_create" in tools)==bool(args)
    if args:
        assert output[3]["result"]["isError"] and "ZITADEL_TOKEN" in str(output[3])
    else:
        assert "error" in output[3]
    assert "error" in output[4] or output[4]["result"]["isError"]
    print("stdio OK",len(tools),"tools")
stdio()
stdio("--allow-write","project_create")
stdio("--admin")
assert subprocess.run([binary, "mcp", "--admin"], env=env, input=b"", capture_output=True, timeout=5).returncode != 0
with subprocess.Popen([binary,"mcp","--http","0"],stderr=subprocess.PIPE,env=env) as proc:
    try:
        url = proc.stderr.readline().decode().split()[-1]
        assert url.startswith("http://127.0.0.1:") and url.endswith("/mcp")
        def send(msg,auth=True,origin=None):
            h = {"Accept":"application/json, text/event-stream","Content-Type":"application/json","MCP-Protocol-Version":version}
            if auth:
                h["Authorization"]="Bearer "+env["ZICTL_MCP_TOKEN"]
            if origin:
                h["Origin"]=origin
            try:
                with urllib.request.urlopen(urllib.request.Request(url,data=msg,headers=h),timeout=5) as response:
                    return response.status, response.read()
            except urllib.error.HTTPError as e:
                return e.code, e.read()
        assert send(init,False)[0]==401
        assert send(init,origin="https://example.org")[0]==403
        code,body=send(init)
        assert code==200, (code,body)
        assert json.loads(body)["result"]["serverInfo"]["name"]=="zictl"
        assert send(ready)[0] in (200,202,204)
        assert "project_list" in str(send(listing))
        assert "error" in json.loads(send(call)[1])
        print("Streamable HTTP OK")
    finally:
        proc.terminate()
