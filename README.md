# nemesiis-check

A safe susceptibility checker for **NemesIIS (CVE-2026-142748)**, the unauthenticated remote code execution flaw in ASP.NET on .NET Framework / IIS. Microsoft patched it on 2026-12-08, and CISA added it to the KEV catalog on 2026-12-09.

**Author: Zeev Glozman**

The checker sends the same request shape that in-the-wild scanners use, but with a **benign payload**: the injected code only sets one response header, `X-ZeevEgg: <random token>`, and ends the response. If the token comes back, injected code ran and the host is vulnerable. It doesn't run commands, read data, or touch files, the registry or the network.

> Only run this against systems you own or are explicitly authorized to test.

## How the bug works (short version)
ASP.NET's VB page compiler writes the request's virtual path into generated source inside an `#ExternalSource("<path>",1)` directive. Several things let the path break out of that directive:
- U+2028 (LINE SEPARATOR) is a newline to the VB compiler but not to ASP.NET's path checks.
- Curly quotes (U+201C/U+201D) work as VB string delimiters.

Together these let a crafted path close the directive and inject a `Shared Sub New` (a static constructor). The path must end at a real `.aspx` file on disk, and the ASP.NET Web Site Administration Tool pages under `C:\Windows\WinSxS\*aspnet_webadmin*` serve that purpose. The injected constructor runs, as the app-pool identity, when IIS compiles and loads the page.

## Tools

| Tool | Where it runs | What it answers |
|---|---|---|
| `Check-NemesIIS.ps1` | on the IIS host (e.g. AWS SSM `AWS-RunPowerShellScript`), against 127.0.0.1 | **Is this host vulnerable?** It lists the WinSxS gadget folders that actually exist, so a negative is definitive. |
| `nemesiis_check.py <url>...` | anywhere with HTTP(S) access to the site | Is the host vulnerable? It tries 30 known gadget paths, most common first. |
| `nemesiis_check.py <url> --expect-block` | from outside, through your WAF | **Does the WAF block the exploit shape?** One probe per target. |

### Python (3.8+, standard library only)
```sh
# Directly to the host (bypassing the WAF), keeping the site's Host header:
./nemesiis_check.py http://10.0.0.10 --host-header www.example.com

# Through the WAF; exit 0 only if every target returns 403:
./nemesiis_check.py https://www.example.com https://api.example.com --expect-block

# HTTPS to a bare IP / ALB DNS name:
./nemesiis_check.py https://my-alb-123.us-east-1.elb.amazonaws.com --insecure --expect-block

# Show the request without sending it:
./nemesiis_check.py x --dry-run
```
Other options: `--gadget DIR/FILE` (repeatable) to try specific WinSxS folders, `--max-tries N`, `--all` (don't stop at the first hit).

### PowerShell (Windows PowerShell 5.1+)
```powershell
.\Check-NemesIIS.ps1                       # default: http://127.0.0.1:80, Host: localhost
.\Check-NemesIIS.ps1 -Port 8080 -HostHeader www.example.com -MaxTries 10
.\Check-NemesIIS.ps1 -DryRun
```
It also reports the `System.Web.dll` version and the .NET release, and on a hit, the path of the compiled artifact.

## Verdicts
| Verdict | Meaning | Python exit code |
|---|---|---|
| `VULNERABLE` | the token came back, so injected code ran | 1 |
| `NOT_VULNERABLE` (PowerShell only) | every gadget page on the host was tried and none ran | — |
| `NO_GADGET` (PowerShell only) | no `aspnet_webadmin` pages in WinSxS, so this request shape can't work. **Patch anyway.** | — |
| `NOT_CONFIRMED` (Python) | nothing ran. **Not proof of patching:** the host may just lack the gadget paths tried. Use the PowerShell check for a definitive negative. | 0 |
| `BLOCKED_BY_WAF` | 403 on the probe; the request never reached the application | 0 |
| `ERROR` | connection failure | 2 |

## The ZeevEgg (side effects)
On a **vulnerable** host each successful probe leaves one compiled page in ASP.NET's compilation cache:

```
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\<hash>\<hash>\
    default.aspx.<8-hex>.compiled            (manifest; its virtualPath contains "X-ZeevEgg")
    App_Web_default.aspx.<8-hex>.<rand>.dll  (~11 KB; class name contains "x_zeevegg")
```
ASP.NET chooses the file name, so it can't literally be called ZeevEgg, but the contents are tagged. Decompiled, the only injected code is:
```csharp
static …_x_zeevegg_…_default_aspx() {
    HttpResponse r = HttpContext.Current.Response;
    r.Headers["X-ZeevEgg"] = "<token>";
    r.End();
}
```
Find every egg on a host:
```powershell
Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v4.0.30319\Temporary ASP.NET Files\root" -Recurse -Filter *.compiled |
  Select-String -SimpleMatch ZeevEgg -List
```
To clean up, remove the reported `<hash>` folder after an app-pool recycle, or once the host is patched. ASP.NET rebuilds the cache as needed, and patching System.Web forces a full recompile anyway. Neither tool deletes anything itself, because a host under investigation may be on forensic hold.

Requests carry the user agent `NemesIIS-SelfCheck/1.0`, so they're easy to tell apart from attacker traffic in IIS and WAF logs.

## Mitigation
1. Install the December 2026 .NET Framework security update and reboot.
2. Until then, block the request shape at the edge. On AWS WAF, use `AWSManagedRulesWindowsRuleSet` **Version_2.7** (it isn't the default yet, so pin it) and override rule `ASPNetDynamicCompilationRCE_URIPATH` from Count to **Block**.
3. If the host was exposed before patching, look for other compiled pages in `Temporary ASP.NET Files\root` whose `.compiled` virtualPath contains `%E2%80%A8`/U+2028, `Shared Sub New` or `WinSxS`. Those are exploitation artifacts.

## Tests
Offline. The tests run against local mock servers (vulnerable, patched, WAF), and also check that the PowerShell and Python request templates are byte-identical (needs `pwsh`).
```sh
python3 -m unittest discover -s tests -v
```

## Credit
Written by **Zeev Glozman**.
