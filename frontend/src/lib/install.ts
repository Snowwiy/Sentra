// Install instructions for the Linux agent (agent/packaging/linux, docs/agent-linux-installation.md)
// y para Windows (agent/packaging/windows, docs/agent-windows-installation.md)
// y macOS (agent/packaging/macos, docs/agent-macos-installation.md).
// Pure functions: the one-time token only passes through here to build the text the operator
// copies; nothing is stored or logged.

export type InstallMethod = "file" | "inline";
/** Windows: "prompt" (aviso oculto del instalador, recomendado) o "file" (-TokenFile). */
export type WindowsInstallMethod = "prompt" | "file";
export type InstallPackage = "tarball" | "deb";

export interface InstallStep {
  title: string;
  command: string;
  /** The command contains the one-time token itself. */
  secret?: boolean;
}

export interface ServerUrlCheck {
  /** Normalized URL (trimmed, no trailing slash). */
  url: string;
  valid: boolean;
  /**
   * Fase 7D.1 (H04): http:// hacia otra máquina. El agente 0.7.0 y sus instaladores lo
   * rechazan (la credencial viajaría sin cifrar), así que la URL no es válida.
   */
  insecure: boolean;
  /** localhost/127.x/::1: another machine cannot reach it. */
  loopback: boolean;
}

// Same rule as the installer's --server check (install-sentra-agent.sh).
const SERVER_URL = /^https?:\/\/[A-Za-z0-9.:_[\]-]+(\/[A-Za-z0-9._~/-]*)?$/;
// What the server generates: prefix + URL-safe base64. Anything else is never put into a
// shell command.
const TOKEN = /^sentra_et_[A-Za-z0-9_-]{20,200}$/;

export function checkServerUrl(raw: string): ServerUrlCheck {
  const url = raw.trim().replace(/\/+$/, "");
  const wellFormed = SERVER_URL.test(url);
  let loopback = false;
  if (wellFormed) {
    try {
      const host = new URL(url).hostname.replace(/^\[|\]$/g, "").toLowerCase();
      // 127.x solo como literal IPv4: "127.evil.example" es un nombre DNS cualquiera.
      loopback = host === "localhost" || host === "::1" || /^127(\.\d{1,3}){3}$/.test(host);
    } catch {
      return { url, valid: false, insecure: false, loopback: false };
    }
  }
  // Misma regla que el agente (config.insecure_url_reason): https, o http solo a loopback.
  const insecure = wellFormed && url.startsWith("http://") && !loopback;
  return { url, valid: wellFormed && !insecure, insecure, loopback };
}

export function isEnrollmentToken(value: string): boolean {
  return TOKEN.test(value);
}

/** POSIX single-quote quoting. */
export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export const TOKEN_FILE = "enrollment.token";

/**
 * Commands to run on the Linux host, in order.
 * - "file" (recommended): the token is typed at a silent prompt into a 0600 file, so it never
 *   appears in a command line, the shell history or `ps`; the installer deletes the file.
 * - "inline": `--token`; quicker, but the token stays in the shell history.
 */
export function installSteps(options: {
  serverUrl: string;
  token: string;
  method: InstallMethod;
  pkg: InstallPackage;
}): InstallStep[] {
  const { serverUrl, token, method, pkg } = options;
  const server = checkServerUrl(serverUrl);
  if (!server.valid) throw new Error("URL del servidor no válida");
  if (!isEnrollmentToken(token)) throw new Error("Token de instalación no válido");

  const steps: InstallStep[] =
    pkg === "tarball"
      ? [
          {
            title: "Extrae el paquete (sentra-agent-<versión>-linux-x86_64.tar.gz) y entra en la carpeta",
            command:
              "tar xzf sentra-agent-*-linux-x86_64.tar.gz && cd sentra-agent-*-linux-x86_64",
          },
        ]
      : [
          {
            title: "Instala el paquete .deb",
            command: "sudo apt install ./sentra-agent_*_amd64.deb",
          },
        ];
  const installer = pkg === "tarball" ? "sudo ./install-sentra-agent.sh" : "sudo sentra-agent-setup";
  const serverArg = `--server ${shellQuote(server.url)}`;

  if (method === "file") {
    steps.push(
      {
        title: "Guarda el token en un archivo privado: pega el token cuando lo pida (no se muestra ni queda en el historial)",
        command: `(umask 077; read -rsp 'Token de instalación: ' t && printf '%s\\n' "$t" > ${TOKEN_FILE}); echo`,
      },
      {
        title: "Instala, registra y arranca el agente (el archivo del token se borra al terminar)",
        command: `${installer} ${serverArg} --token-file ./${TOKEN_FILE}`,
      },
    );
  } else {
    steps.push({
      title: "Instala, registra y arranca el agente",
      command: `${installer} ${serverArg} --token ${shellQuote(token)}`,
      secret: true,
    });
  }
  steps.push({ title: "Comprueba el servicio", command: "systemctl status sentra-agent" });
  return steps;
}

/** Comillas simples de PowerShell: dentro solo hay que duplicar la comilla simple. */
export function psQuote(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

export const WINDOWS_PACKAGE = "sentra-agent-<versión>-windows-x86_64.zip";

/**
 * Comandos para el equipo Windows, en orden, en PowerShell abierto como administrador.
 * El token nunca va en un comando: el instalador lo pide en un aviso sin eco (no queda en el
 * historial de PSReadLine ni en la línea de comandos de ningún proceso), o se guarda antes en
 * un archivo con -TokenFile, que el instalador borra al registrarse.
 * `reenroll` añade -Reenroll: un agente revocado y reactivado conserva su identidad, y sin esa
 * opción el instalador la reutilizaría sin pedir token.
 */
export function windowsInstallSteps(options: {
  serverUrl: string;
  method: WindowsInstallMethod;
  reenroll?: boolean;
}): InstallStep[] {
  const { serverUrl, method, reenroll = false } = options;
  const server = checkServerUrl(serverUrl);
  if (!server.valid) throw new Error("URL del servidor no válida");

  const installer =
    "powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-sentra-agent.ps1" +
    ` -Server ${psQuote(server.url)}${reenroll ? " -Reenroll" : ""}`;
  const steps: InstallStep[] = [
    {
      title: `Descomprime el paquete (${WINDOWS_PACKAGE}) y entra en la carpeta`,
      command:
        "Expand-Archive -Path .\\sentra-agent-*-windows-x86_64.zip -DestinationPath . -Force; " +
        "Set-Location .\\sentra-agent-*-windows-x86_64",
    },
  ];
  if (method === "prompt") {
    steps.push({
      title:
        "Instala, registra y arranca el servicio: pega el token cuando lo pida (no se muestra ni queda en el historial)",
      command: installer,
    });
  } else {
    steps.push(
      {
        title: "Guarda el token en un archivo: pégalo cuando lo pida (no se muestra)",
        command:
          "$t = Read-Host 'Token de instalación' -AsSecureString; " +
          `[IO.File]::WriteAllText("$PWD\\${TOKEN_FILE}", [Net.NetworkCredential]::new('', $t).Password)`,
      },
      {
        title: "Instala, registra y arranca el servicio (el archivo del token se borra al terminar)",
        command: `${installer} -TokenFile .\\${TOKEN_FILE}`,
      },
    );
  }
  steps.push({ title: "Comprueba el servicio", command: "Get-Service SentraAgent" });
  return steps;
}

export type MacInstallPackage = "pkg" | "tarball";
export type MacArchitecture = "arm64" | "x86_64";

/**
 * Comandos para el Mac, en orden, en Terminal (zsh por defecto, también bash 3.2).
 * El instalador de macOS solo acepta el token por archivo (--token-file): se escribe con un
 * aviso sin eco en un archivo 0600 y nunca aparece en una línea de comandos, en `ps` ni en el
 * historial; el instalador lo borra al registrarse. `printf` + `read -rs` en vez de
 * `read -rsp` porque en zsh -p no es el aviso sino la lectura de un coproceso.
 * El .pkg sale sin firmar ni notarizar: Gatekeeper no lo abre con doble clic, por eso se
 * instala con `installer` desde Terminal (ver docs/agent-macos-installation.md).
 */
export function macosInstallSteps(options: {
  serverUrl: string;
  pkg: MacInstallPackage;
  arch: MacArchitecture;
}): InstallStep[] {
  const { serverUrl, pkg, arch } = options;
  const server = checkServerUrl(serverUrl);
  if (!server.valid) throw new Error("URL del servidor no válida");

  const name = `sentra-agent-*-macos-${arch}`;
  const steps: InstallStep[] = [
    {
      title: "Guarda el token en un archivo privado: pega el token cuando lo pida (no se muestra ni queda en el historial)",
      command: `(umask 077; printf 'Token de instalación: '; read -rs t && printf '%s\\n' "$t" > ${TOKEN_FILE}); echo`,
    },
  ];
  const serverArg = `--server ${shellQuote(server.url)} --token-file ./${TOKEN_FILE}`;
  if (pkg === "pkg") {
    steps.push(
      {
        title: `Instala el paquete (${name}-unsigned.pkg)`,
        command: `sudo installer -pkg ./${name}-unsigned.pkg -target /`,
      },
      {
        title: "Registra y arranca el agente (el archivo del token se borra al terminar)",
        command: `sudo /Library/Sentra/Agent/bin/sentra-agent-setup ${serverArg}`,
      },
    );
  } else {
    steps.push(
      {
        title: `Extrae el paquete (${name}.tar.gz)`,
        command: `tar xzf ${name}.tar.gz`,
      },
      {
        title: "Instala, registra y arranca el agente (el archivo del token se borra al terminar)",
        command: `sudo ./${name}/install-sentra-agent.sh ${serverArg}`,
      },
    );
  }
  steps.push({ title: "Comprueba el servicio", command: "sudo launchctl print system/com.sentra.agent" });
  return steps;
}

// Paquete de enrolamiento por equipo (docs/agent-enrollment.md). Mismo patrón de
// hostname que el servidor (PACKAGE_HOSTNAME_PATTERN) y nombre de archivo que genera
// (safe_host_component: solo letras, dígitos y guiones, como mucho 63).
const PACKAGE_HOSTNAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;
const PACKAGE_FILENAME = /^sentra-enrollment-[A-Za-z0-9][A-Za-z0-9-]{0,62}\.conf$/;

/** Nombre del .conf dentro del ZIP, calculado igual que el servidor. */
export function packageConfName(hostname: string): string {
  const host = hostname.replace(/[^A-Za-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63).replace(/-+$/g, "");
  return `sentra-enrollment-${host || "HOST"}.conf`;
}

export function isPackageHostname(value: string): boolean {
  return PACKAGE_HOSTNAME.test(value);
}

export type PackagePlatform = "linux" | "windows" | "macos";

/**
 * Comandos para instalar con el paquete de enrolamiento descargado del panel. El paquete trae
 * la URL del servidor y el token, así que ningún comando lleva ni el token ni -Server: solo
 * la ruta del archivo, que el instalador comprueba (plataforma, hostname, caducidad) y borra
 * al registrarse. El nombre del archivo lo genera el servidor; aun así se valida antes de
 * ponerlo en un comando.
 */
export function packageInstallSteps(options: {
  platform: PackagePlatform;
  filename: string;
  linuxPkg?: InstallPackage;
  macPkg?: MacInstallPackage;
  arch?: MacArchitecture;
  linuxArch?: "amd64" | "arm64";
}): InstallStep[] {
  const { platform, filename, linuxPkg = "tarball", macPkg = "pkg", arch = "arm64", linuxArch = "amd64" } = options;
  if (!PACKAGE_FILENAME.test(filename)) throw new Error("Nombre de paquete no válido");

  if (platform === "windows") {
    return [
      {
        title: `Descomprime el paquete del agente (${WINDOWS_PACKAGE}) y entra en la carpeta`,
        command:
          "Expand-Archive -Path .\\sentra-agent-*-windows-x86_64.zip -DestinationPath . -Force; " +
          "Set-Location .\\sentra-agent-*-windows-x86_64",
      },
      {
        title: "Instala, registra y arranca el servicio con el paquete de enrolamiento (se borra al terminar)",
        command:
          "powershell -NoProfile -ExecutionPolicy Bypass -File .\\install-sentra-agent.ps1" +
          ` -EnrollmentPackage ${psQuote(`..\\${filename}`)}`,
      },
      { title: "Comprueba el servicio", command: "Get-Service SentraAgent" },
    ];
  }
  if (platform === "macos") {
    const name = `sentra-agent-*-macos-${arch}`;
    const steps: InstallStep[] =
      macPkg === "pkg"
        ? [
            {
              title: `Instala el paquete (${name}-unsigned.pkg)`,
              command: `sudo installer -pkg ./${name}-unsigned.pkg -target /`,
            },
            {
              title: "Registra y arranca el agente con el paquete de enrolamiento (se borra al terminar)",
              command: `sudo /Library/Sentra/Agent/bin/sentra-agent-setup --enrollment-package ${shellQuote(`./${filename}`)}`,
            },
          ]
        : [
            { title: `Extrae el paquete (${name}.tar.gz)`, command: `tar xzf ${name}.tar.gz` },
            {
              title: "Instala, registra y arranca el agente con el paquete de enrolamiento (se borra al terminar)",
              command: `sudo ./${name}/install-sentra-agent.sh --enrollment-package ${shellQuote(`./${filename}`)}`,
            },
          ];
    steps.push({ title: "Comprueba el servicio", command: "sudo launchctl print system/com.sentra.agent" });
    return steps;
  }
  const tarArch = linuxArch === "arm64" ? "aarch64" : "x86_64";
  const steps: InstallStep[] =
    linuxPkg === "tarball"
      ? [
          {
            title: `Extrae el paquete (sentra-agent-<versión>-linux-${tarArch}.tar.gz) y entra en la carpeta`,
            command: `tar xzf sentra-agent-*-linux-${tarArch}.tar.gz && cd sentra-agent-*-linux-${tarArch}`,
          },
          {
            title: "Instala, registra y arranca el agente con el paquete de enrolamiento (se borra al terminar)",
            command: `sudo ./install-sentra-agent.sh --enrollment-package ${shellQuote(`../${filename}`)}`,
          },
        ]
      : [
          { title: "Instala el paquete .deb", command: `sudo apt install ./sentra-agent_*_${linuxArch}.deb` },
          {
            title: "Registra y arranca el agente con el paquete de enrolamiento (se borra al terminar)",
            command: `sudo sentra-agent-setup --enrollment-package ${shellQuote(`./${filename}`)}`,
          },
        ];
  steps.push({ title: "Comprueba el servicio", command: "systemctl status sentra-agent" });
  return steps;
}

/** Whole minutes between two ISO timestamps (the token lifetime shown to the operator). */
export function lifetimeMinutes(createdAt: string, expiresAt: string): number {
  return Math.round((new Date(expiresAt).getTime() - new Date(createdAt).getTime()) / 60_000);
}

/** "mm:ss" left until `expiresAt`, or null when already expired. */
export function timeLeft(expiresAt: string, now = Date.now()): string | null {
  const seconds = Math.floor((new Date(expiresAt).getTime() - now) / 1000);
  if (seconds <= 0) return null;
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}
