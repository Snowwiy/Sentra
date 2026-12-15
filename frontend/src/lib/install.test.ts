import { describe, expect, it } from "vitest";
import {
  checkServerUrl,
  installSteps,
  isEnrollmentToken,
  lifetimeMinutes,
  macosInstallSteps,
  psQuote,
  shellQuote,
  timeLeft,
  windowsInstallSteps,
  isPackageHostname,
  packageConfName,
  packageInstallSteps,
} from "./install";

// Test value only: the right shape, never issued by a server.
const TOKEN = "sentra_et_TEST-not-a-real-token_0123456789abcdef";

describe("checkServerUrl", () => {
  it("accepts HTTPS LAN URLs and rejects plain HTTP to another machine (7D.1 H04)", () => {
    expect(checkServerUrl(" http://192.168.50.201:8000/ ")).toEqual({
      url: "http://192.168.50.201:8000",
      valid: false,
      insecure: true,
      loopback: false,
    });
    expect(checkServerUrl("https://sentra.lan")).toEqual({
      url: "https://sentra.lan",
      valid: true,
      insecure: false,
      loopback: false,
    });
    expect(checkServerUrl("https://[fd00::5]:8443").valid).toBe(true);
    expect(checkServerUrl("http://[fd00::5]:8000").valid).toBe(false);
    // Un nombre que solo empieza por 127. no es loopback.
    expect(checkServerUrl("http://127.evil.example").valid).toBe(false);
  });

  it("flags loopback addresses, which another machine cannot reach", () => {
    for (const url of ["http://localhost:8000", "http://127.0.0.1:8000", "http://[::1]:8000"]) {
      expect(checkServerUrl(url)).toMatchObject({ loopback: true, valid: true, insecure: false });
    }
  });

  it("rejects anything that is not a plain http(s) URL", () => {
    for (const url of ["", "192.168.1.2:8000", "ftp://x", "http://x; rm -rf /", "http://a b", "http://x/$(id)"]) {
      expect(checkServerUrl(url).valid).toBe(false);
    }
  });
});

describe("installSteps", () => {
  const base = { serverUrl: "https://192.168.50.201:8443", token: TOKEN };

  it("recommended method never puts the token in a command", () => {
    const steps = installSteps({ ...base, method: "file", pkg: "tarball" });
    const text = steps.map((s) => s.command).join("\n");
    expect(text).not.toContain(TOKEN);
    expect(text).toContain("read -rsp");
    expect(text).toContain("umask 077");
    expect(text).toContain(
      "sudo ./install-sentra-agent.sh --server 'https://192.168.50.201:8443' --token-file ./enrollment.token",
    );
    expect(steps.some((s) => s.secret)).toBe(false);
    expect(steps.at(-1)?.command).toBe("systemctl status sentra-agent");
  });

  it("quick method passes the token quoted and marks the step as secret", () => {
    const steps = installSteps({ ...base, method: "inline", pkg: "tarball" });
    const install = steps.find((s) => s.secret);
    expect(install?.command).toBe(
      `sudo ./install-sentra-agent.sh --server 'https://192.168.50.201:8443' --token '${TOKEN}'`,
    );
  });

  it("uses sentra-agent-setup with the .deb", () => {
    const text = installSteps({ ...base, method: "file", pkg: "deb" }).map((s) => s.command).join("\n");
    expect(text).toContain("sudo apt install ./sentra-agent_*_amd64.deb");
    expect(text).toContain("sudo sentra-agent-setup --server");
  });

  it("refuses values that could break out of the shell command", () => {
    expect(() => installSteps({ ...base, token: "sentra_et_x'; rm -rf / #", method: "inline", pkg: "deb" })).toThrow();
    expect(() => installSteps({ ...base, serverUrl: "http://x'$(id)", method: "file", pkg: "deb" })).toThrow();
    expect(isEnrollmentToken(TOKEN)).toBe(true);
    expect(shellQuote("a'b")).toBe(`'a'\\''b'`);
  });
});

describe("windowsInstallSteps", () => {
  const serverUrl = "https://192.168.50.201:8443";

  it("prompt method: one PowerShell command, never the token", () => {
    const steps = windowsInstallSteps({ serverUrl, method: "prompt" });
    expect(steps.map((s) => s.command)).toEqual([
      "Expand-Archive -Path .\\sentra-agent-*-windows-x86_64.zip -DestinationPath . -Force; Set-Location .\\sentra-agent-*-windows-x86_64",
      "powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-sentra-agent.ps1 -Server 'https://192.168.50.201:8443'",
      "Get-Service SentraAgent",
    ]);
    expect(steps.some((s) => s.secret)).toBe(false);
  });

  it("file method writes the token from a hidden prompt and passes -TokenFile", () => {
    const text = windowsInstallSteps({ serverUrl, method: "file" }).map((s) => s.command).join("\n");
    expect(text).toContain("Read-Host 'Token de instalación' -AsSecureString");
    expect(text).toContain("-TokenFile .\\enrollment.token");
    expect(text).not.toContain("sentra_et_");
  });

  it("adds -Reenroll for a known agent and rejects unsafe URLs", () => {
    const text = windowsInstallSteps({ serverUrl, method: "prompt", reenroll: true }).map((s) => s.command).join("\n");
    expect(text).toContain("-Server 'https://192.168.50.201:8443' -Reenroll");
    expect(() => windowsInstallSteps({ serverUrl: "http://x'; Remove-Item C:\\ #", method: "prompt" })).toThrow();
    expect(psQuote("a'b")).toBe("'a''b'");
  });
});

describe("macosInstallSteps", () => {
  const serverUrl = "https://sentra.example.lan:8443/";

  it("pkg: installer from Terminal, then setup with a private token file", () => {
    const steps = macosInstallSteps({ serverUrl, pkg: "pkg", arch: "arm64" });
    const text = steps.map((s) => s.command).join("\n");
    expect(steps.map((s) => s.command)).toEqual([
      "(umask 077; printf 'Token de instalación: '; read -rs t && printf '%s\\n' \"$t\" > enrollment.token); echo",
      "sudo installer -pkg ./sentra-agent-*-macos-arm64-unsigned.pkg -target /",
      "sudo /Library/Sentra/Agent/bin/sentra-agent-setup --server 'https://sentra.example.lan:8443' --token-file ./enrollment.token",
      "sudo launchctl print system/com.sentra.agent",
    ]);
    // zsh: -p en read no es un aviso; y el token nunca va en un comando.
    expect(text).not.toContain("read -rsp");
    expect(text).not.toContain("--token ");
    expect(steps.some((s) => s.secret)).toBe(false);
  });

  it("tarball: extracts the Intel package and runs its installer", () => {
    const text = macosInstallSteps({ serverUrl, pkg: "tarball", arch: "x86_64" }).map((s) => s.command).join("\n");
    expect(text).toContain("tar xzf sentra-agent-*-macos-x86_64.tar.gz");
    expect(text).toContain("sudo ./sentra-agent-*-macos-x86_64/install-sentra-agent.sh --server 'https://sentra.example.lan:8443' --token-file ./enrollment.token");
    expect(text).not.toContain("sentra_et_");
  });

  it("rejects unsafe URLs", () => {
    expect(() => macosInstallSteps({ serverUrl: "http://x'; rm -rf / #", pkg: "pkg", arch: "arm64" })).toThrow();
  });
});

describe("token lifetime", () => {
  it("computes minutes and the countdown", () => {
    expect(lifetimeMinutes("2026-10-04T10:00:00Z", "2026-10-04T10:15:00Z")).toBe(15);
    const expires = "2026-10-04T10:15:00Z";
    expect(timeLeft(expires, Date.parse("2026-10-04T10:00:00Z"))).toBe("15:00");
    expect(timeLeft(expires, Date.parse("2026-10-04T10:14:55Z"))).toBe("0:05");
    expect(timeLeft(expires, Date.parse("2026-10-04T10:15:00Z"))).toBeNull();
  });
});

describe("packageInstallSteps", () => {
  const filename = "sentra-enrollment-PC-ANA.conf";
  const text = (steps: { command: string }[]) => steps.map((s) => s.command).join("\n");

  it("uses only the package path: no token and no server in any command", () => {
    const windows = text(packageInstallSteps({ platform: "windows", filename }));
    expect(windows).toContain("-File .\\install-sentra-agent.ps1 -EnrollmentPackage '..\\sentra-enrollment-PC-ANA.conf'");
    expect(windows).not.toContain("-Server");
    const linux = text(packageInstallSteps({ platform: "linux", filename }));
    expect(linux).toContain("sudo ./install-sentra-agent.sh --enrollment-package '../sentra-enrollment-PC-ANA.conf'");
    expect(linux).not.toContain("--server");
    const deb = text(packageInstallSteps({ platform: "linux", filename, linuxPkg: "deb" }));
    expect(deb).toContain("sudo sentra-agent-setup --enrollment-package './sentra-enrollment-PC-ANA.conf'");
    const mac = text(packageInstallSteps({ platform: "macos", filename }));
    expect(mac).toContain(
      "sudo /Library/Sentra/Agent/bin/sentra-agent-setup --enrollment-package './sentra-enrollment-PC-ANA.conf'",
    );
    const macTar = text(packageInstallSteps({ platform: "macos", filename, macPkg: "tarball", arch: "x86_64" }));
    expect(macTar).toContain("sudo ./sentra-agent-*-macos-x86_64/install-sentra-agent.sh --enrollment-package");
  });

  it("refuses a file name that is not one the server generates", () => {
    for (const bad of [
      "x.conf",
      "sentra-enrollment-a b.conf",
      "sentra-enrollment-x'; rm -rf ~.conf",
      "../sentra-enrollment-x.conf",
      "sentra-enrollment-a.b.conf",
    ]) {
      expect(() => packageInstallSteps({ platform: "linux", filename: bad })).toThrow();
    }
  });

  it("uses the arm64 Linux artifacts when the package is for arm64", () => {
    const tar = text(packageInstallSteps({ platform: "linux", filename, linuxArch: "arm64" }));
    expect(tar).toContain("tar xzf sentra-agent-*-linux-aarch64.tar.gz");
    const deb = text(packageInstallSteps({ platform: "linux", filename, linuxPkg: "deb", linuxArch: "arm64" }));
    expect(deb).toContain("sudo apt install ./sentra-agent_*_arm64.deb");
  });

  it("names the .conf like the server", () => {
    expect(packageConfName("srv_01.corp.local")).toBe("sentra-enrollment-srv-01-corp-local.conf");
    expect(packageConfName("...")).toBe("sentra-enrollment-HOST.conf");
  });

  it("validates hostnames like the server", () => {
    expect(isPackageHostname("PC-ANA")).toBe(true);
    expect(isPackageHostname("mac-ana.local")).toBe(true);
    for (const bad of ["", "-pc", "pc ana", "pc\nx", 'pc"']) expect(isPackageHostname(bad)).toBe(false);
  });
});
