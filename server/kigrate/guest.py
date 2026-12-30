"""Préparation de l'invité avant la bascule, et reprise de son identité réseau après.

Sans agent à installer à la main : les scripts sont envoyés et lancés par les VMware Tools (opérations invitées,
compte invité fourni dans le plan) sur la source, puis par qemu-guest-agent sur la cible Proxmox.

Linux (Debian / Ubuntu, RHEL et dérivés) : modules VirtIO forcés dans l'initramfs (update-initramfs ou dracut),
qemu-guest-agent installé, chargeur EFI de secours (\\EFI\\BOOT\\BOOTX64.EFI) présent, noms d'interface épinglés par
adresse MAC (fichiers systemd .link), configuration réseau relevée. Rien n'est retiré : la VM redémarre aussi sur
vSphere (open-vm-tools ne démarre que sous VMware, qemu-guest-agent que sous KVM).

Windows : configuration réseau relevée par adresse MAC (C:\\Program Files\\kigrate\\reseau.json), pilotes et agent
virtio-win installés (virtio-win-guest-tools.exe), pilote de stockage vioscsi déclaré au démarrage (Start=0), tâche
planifiée « kigrate-plateforme » exécutée à chaque démarrage : sur KVM elle désactive les VMware Tools, sur VMware
elle les réactive ; dans les deux cas elle retire les cartes réseau fantômes et réapplique la configuration IP à la
carte de même adresse MAC."""
from __future__ import annotations

import base64
import json
import os
import time


from . import config

LINUX_PREP = r'''#!/bin/sh
set -e
log() { echo "kigrate: $*"; }
MODS="virtio_pci virtio_scsi virtio_blk virtio_net virtio_console"
if command -v update-initramfs >/dev/null 2>&1; then
  for m in $MODS; do grep -qx "$m" /etc/initramfs-tools/modules 2>/dev/null || echo "$m" >> /etc/initramfs-tools/modules; done
  INITRD="update-initramfs -u -k all"
elif command -v dracut >/dev/null 2>&1; then
  echo "add_drivers+=\" $MODS \"" > /etc/dracut.conf.d/kigrate-virtio.conf
  INITRD="dracut -f --regenerate-all"
else
  log "ni update-initramfs ni dracut"; exit 3
fi
if ! command -v qemu-ga >/dev/null 2>&1 && [ ! -x /usr/bin/qemu-ga ] && [ ! -x /usr/sbin/qemu-ga ]; then
  if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y -q qemu-guest-agent
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q qemu-guest-agent
  elif command -v zypper >/dev/null 2>&1; then zypper -n install qemu-guest-agent
  fi
fi
systemctl enable qemu-guest-agent >/dev/null 2>&1 || true
# noms d'interface épinglés par adresse MAC : la carte virtio-net de même MAC garde le nom de la carte vmxnet3
mkdir -p /etc/systemd/network
for d in /sys/class/net/*; do
  n=$(basename "$d"); [ "$n" = lo ] && continue; [ -e "$d/device" ] || continue
  mac=$(cat "$d/address")
  printf '[Match]\nMACAddress=%s\nType=ether\n\n[Link]\nName=%s\n' "$mac" "$n" > "/etc/systemd/network/10-kigrate-$n.link"
done
# chargeur EFI de secours : OVMF démarre \EFI\BOOT\BOOTX64.EFI sans les entrées NVRAM de la source
if [ -d /sys/firmware/efi ] && [ -d /boot/efi/EFI ]; then
  if [ ! -f /boot/efi/EFI/BOOT/BOOTX64.EFI ] && [ ! -f /boot/efi/EFI/BOOT/bootx64.efi ]; then
    src=$(dirname "$(ls /boot/efi/EFI/*/shimx64.efi 2>/dev/null | head -1)")
    if [ -n "$src" ] && [ "$src" != . ]; then
      mkdir -p /boot/efi/EFI/BOOT
      cp "$src/shimx64.efi" /boot/efi/EFI/BOOT/BOOTX64.EFI
      for f in grubx64.efi mmx64.efi grub.cfg; do [ -f "$src/$f" ] && cp "$src/$f" /boot/efi/EFI/BOOT/; done
      log "chargeur de secours copié depuis $src"
    fi
  fi
fi
$INITRD >/dev/null 2>&1
mkdir -p /var/lib/kigrate
{ echo '{"addr":'; ip -j addr; echo ',"route":'; ip -j route; echo ',"links":'; ls /etc/systemd/network/ | sed 's/.*/"&"/' | paste -sd, | sed 's/^/[/;s/$/]/'; echo '}'; } > /var/lib/kigrate/reseau.json
lsinitrd 2>/dev/null | grep -c virtio_scsi >/dev/null 2>&1 || true
for k in /boot/initrd.img-* /boot/initramfs-*.img; do
  [ -f "$k" ] || continue
  if (lsinitramfs "$k" 2>/dev/null || lsinitrd "$k" 2>/dev/null) | grep -q virtio_scsi; then log "virtio_scsi présent dans $k"; fi
done
log "préparation terminée"
'''

WIN_PLATFORM = r'''# kigrate : identité réseau et outils selon la plateforme (tâche planifiée au démarrage, SYSTEM)
$ErrorActionPreference = 'Continue'
$base = 'C:\Program Files\kigrate'
Start-Transcript -Path "$base\plateforme.log" -Append | Out-Null
$fab = (Get-CimInstance Win32_ComputerSystem).Manufacturer
$kvm = $fab -match 'QEMU|Proxmox' -or (Get-CimInstance Win32_ComputerSystemProduct).Vendor -match 'QEMU'
Write-Output "démarrage sur $fab (KVM=$kvm)"
foreach ($s in 'VMTools', 'VGAuthService', 'vm3dservice') {
  if (Get-Service $s -ErrorAction SilentlyContinue) {
    if ($kvm) { Set-Service $s -StartupType Disabled; Stop-Service $s -Force -ErrorAction SilentlyContinue }
    else { Set-Service $s -StartupType Automatic; Start-Service $s -ErrorAction SilentlyContinue }
  }
}
if (Get-Service QEMU-GA -ErrorAction SilentlyContinue) {
  if ($kvm) { Set-Service QEMU-GA -StartupType Automatic; Start-Service QEMU-GA -ErrorAction SilentlyContinue }
  else { Set-Service QEMU-GA -StartupType Manual }
}
# cartes réseau fantômes (matériel de l'autre plateforme) retirées
Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | Where-Object { $_.Present -eq $false } | ForEach-Object {
  Write-Output "carte fantôme retirée : $($_.FriendlyName)"; pnputil /remove-device "$($_.InstanceId)" | Out-Null }
$cfgFile = "$base\reseau.json"
if (Test-Path $cfgFile) {
  $cfg = Get-Content $cfgFile -Raw | ConvertFrom-Json
  foreach ($c in @($cfg)) {
    $mac = ($c.mac -replace ':', '-').ToUpper()
    $a = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.MacAddress -eq $mac }
    if (-not $a) { Write-Output "aucune carte pour $mac"; continue }
    if ($a.Name -ne $c.name -and -not (Get-NetAdapter -Name $c.name -ErrorAction SilentlyContinue)) {
      Rename-NetAdapter -Name $a.Name -NewName $c.name; $a = Get-NetAdapter -Name $c.name }
    if ($c.dhcp) { Set-NetIPInterface -InterfaceIndex $a.ifIndex -Dhcp Enabled; continue }
    $cur = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq 'Manual')
    $want = @($c.ipv4 | ForEach-Object { $_.ip })
    if ((@($cur.IPAddress) -join ',') -eq ($want -join ',')) { Write-Output "$($c.name) déjà configurée"; continue }
    Set-NetIPInterface -InterfaceIndex $a.ifIndex -Dhcp Disabled
    Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    $first = $true
    foreach ($ip in @($c.ipv4)) {
      if ($first -and $c.gateway) { New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $ip.ip -PrefixLength $ip.prefix -DefaultGateway $c.gateway | Out-Null }
      else { New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $ip.ip -PrefixLength $ip.prefix | Out-Null }
      $first = $false
    }
    if ($c.dns) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @($c.dns) }
    Write-Output "$($c.name) ($mac) : $($want -join ', ') réappliquée"
  }
}
Stop-Transcript | Out-Null
'''

WIN_PREP = r'''$ErrorActionPreference = 'Stop'
$base = 'C:\Program Files\kigrate'
# 1. configuration réseau relevée par adresse MAC
$res = @()
foreach ($a in Get-NetAdapter -Physical | Where-Object Status -ne 'Not Present') {
  $ipif = Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4
  $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq 'Manual' | ForEach-Object { @{ ip = $_.IPAddress; prefix = $_.PrefixLength } })
  $gw = (Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
  $dns = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses)
  $res += @{ name = $a.Name; mac = $a.MacAddress; dhcp = ($ipif.Dhcp -eq 'Enabled'); ipv4 = $ips; gateway = $gw; dns = $dns }
}
ConvertTo-Json -InputObject @($res) -Depth 5 | Set-Content -Encoding UTF8 "$base\reseau.json"
# 2. pilotes et agent virtio-win
$gt = "$base\virtio-win-guest-tools.exe"
if (-not (Get-Service QEMU-GA -ErrorAction SilentlyContinue)) {
  if (-not (Test-Path $gt)) { throw "virtio-win-guest-tools.exe absent" }
  $p = Start-Process -FilePath $gt -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
  if ($p.ExitCode -notin 0, 3010) { throw "virtio-win-guest-tools : code $($p.ExitCode)" }
}
# 3. pilote de stockage vioscsi chargé dès le démarrage (sinon INACCESSIBLE_BOOT_DEVICE sur VirtIO SCSI)
$inf = Get-ChildItem 'C:\Windows\System32\DriverStore\FileRepository' -Recurse -Filter vioscsi.inf -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $inf) { throw "vioscsi absent du magasin de pilotes" }
$sys = Join-Path $inf.DirectoryName 'vioscsi.sys'
Copy-Item $sys 'C:\Windows\System32\drivers\vioscsi.sys' -Force
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\vioscsi'
if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
Set-ItemProperty $k -Name Type -Value 1 -Type DWord
Set-ItemProperty $k -Name Start -Value 0 -Type DWord
Set-ItemProperty $k -Name ErrorControl -Value 1 -Type DWord
Set-ItemProperty $k -Name ImagePath -Value 'System32\drivers\vioscsi.sys' -Type ExpandString
Set-ItemProperty $k -Name Group -Value 'SCSI miniport' -Type String
# 3 bis. contrôleur SATA (AHCI, pilote fourni par Windows) : disque de démarrage des VM Windows sur Proxmox. Windows
# désactive au démarrage les pilotes de démarrage qu'il n'utilise pas (sous-clé StartOverride) : la retirer, sinon
# INACCESSIBLE_BOOT_DEVICE ; idem pour vioscsi (passage ultérieur du disque en VirtIO SCSI)
foreach ($s in 'storahci', 'vioscsi') {
  $so = "HKLM:\SYSTEM\CurrentControlSet\Services\$s\StartOverride"
  if (Test-Path $so) { Remove-Item $so -Recurse -Force }
  Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$s" -Name Start -Value 0 -Type DWord
}
# 4. tâche planifiée « kigrate-plateforme » (script fourni à côté)
$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$base\plateforme.ps1`""
$trg = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName 'kigrate-plateforme' -Action $act -Trigger $trg -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
$svc = Get-Service vioscsi -ErrorAction SilentlyContinue
[pscustomobject]@{ reseau = $res; qemu_ga = [bool](Get-Service QEMU-GA -ErrorAction SilentlyContinue); vioscsi_start = (Get-ItemProperty $k).Start; storahci_override = (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\storahci\StartOverride'); vioscsi_inf = $inf.FullName } | ConvertTo-Json -Depth 5 -Compress
'''


# Le dossier de travail est dans Program Files, où seul un administrateur peut créer (C:\ProgramData, employé jusqu'à la 0.5.2,
# laisse tout utilisateur le faire). La tâche au démarrage est retirée d'abord : quoi qu'il arrive ensuite, plus rien n'est lancé
# en SYSTEM depuis un dossier qui n'est pas sûr ; WIN_PREP la recrée à la fin. Un dossier déjà là est vidé, jamais repris.
_CORPS = r"""$ErrorActionPreference = 'Stop'
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { exit 25 }
$b = 'C:\Program Files\kigrate'
$avant = 'C:\ProgramData\kigrate'
$surs = @('S-1-5-18', 'S-1-5-32-544', (Moi))
"""
_FONCTIONS = r"""function Moi { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
function Proprietaire($p) { (Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]).Value }
function Creer($p) {
  $sd = New-Object Security.AccessControl.DirectorySecurity
  $sd.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
  [void][IO.Directory]::CreateDirectory($p, $sd)
}
function RetirerTache {
  Get-ScheduledTask | Where-Object TaskName -eq 'kigrate-plateforme' | ForEach-Object {
    $_ | Stop-ScheduledTask
    $_ | Unregister-ScheduledTask -Confirm:$false
  }
}
"""
_SUITE = r"""function Lien($p) { ([int][IO.File]::GetAttributes($p) -band 0x400) -ne 0 }
function Effacer($p) {
  for ($i = 0; ; $i++) {
    try { [IO.File]::Delete($p); return } catch { if ($i -ge 5) { throw }; Start-Sleep 1 }
  }
}
try {
  RetirerTache
  if ([IO.File]::Exists($b)) { exit 21 }
  if ([IO.Directory]::Exists($b)) {
    if (Lien $b) { exit 21 }
    if ($surs -notcontains (Proprietaire $b)) { exit 22 }
    $contenu = [IO.Directory]::GetFileSystemEntries($b)
    foreach ($e in $contenu) {
      if (Lien $e) { exit 21 }
      if ([IO.Directory]::Exists($e) -or $surs -notcontains (Proprietaire $e)) { exit 23 }
    }
    foreach ($e in $contenu) { Effacer $e }
    [IO.Directory]::Delete($b)
  }
  Creer $b
} catch { exit 24 }
# dossier d'une version précédente : plus rien ne s'en sert ; seuls les fichiers de kigrate sont effacés
try {
  if ([IO.Directory]::Exists($avant) -and -not (Lien $avant) -and $surs -contains (Proprietaire $avant)) {
    foreach ($n in 'etape.ps1', 'etape.log', 'plateforme.ps1', 'plateforme.log', 'reseau.json', 'virtio-win-guest-tools.exe') {
      [IO.File]::Delete([IO.Path]::Combine($avant, $n))
    }
    [IO.Directory]::Delete($avant)
  }
} catch { }
exit 0
"""
WIN_DOSSIER = _FONCTIONS + _CORPS + _SUITE
WIN_REFUS = {21: 'un lien, une jonction ou un fichier est à sa place ou dedans ; à vérifier puis à supprimer dans la machine',
             22: 'il appartient à un compte sans droit d\'administration ; à vérifier puis à supprimer dans la machine',
             23: 'il contient un élément inattendu ou créé par un autre compte ; à vérifier puis à supprimer dans la machine',
             24: 'création impossible (compte sans droits d\'administration élevés, ou dossier en cours d\'utilisation)',
             25: 'PowerShell est restreint par une stratégie de la machine (mode de langage contraint)'}


class GuestError(RuntimeError):
    pass


def tools_path() -> str:
    return os.path.join(config.OUTILS, 'virtio-win-guest-tools.exe')


def is_windows(vm) -> bool:
    return 'windows' in (vm.config.guestId or '').lower()


def wait_tools(vm, timeout: int = 600):
    t0 = time.time()
    while vm.guest.toolsRunningStatus != 'guestToolsRunning':
        if time.time() - t0 > timeout:
            raise GuestError(f'{vm.name} : VMware Tools non démarrés')
        time.sleep(3)


POWERSHELL = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
DOSSIER_WIN, DOSSIER_LINUX = r'C:\Program Files\kigrate', '/var/lib/kigrate'
PREPARATION = 2                # 2 : dossier de travail réservé aux administrateurs (0.5.3)
JOURNAL = 256 << 10            # octets gardés du journal d'une étape (la fin)
LIGNES = 200                   # lignes de ce journal recopiées dans celui de l'opération


def dossier_sur(conn, vm, auth, windows: bool):
    """Dossier de travail dans l'invité, réservé aux administrateurs : ce qui y est déposé est exécuté en SYSTEM ou root.
    Rien n'y est envoyé avant."""
    if windows:
        # script passé en argument (-EncodedCommand, UTF-16 en base64) : aucun fichier avant que le dossier soit sûr
        code = base64.b64encode(WIN_DOSSIER.encode('utf-16-le')).decode()
        rc = conn.guest_run(vm, auth, POWERSHELL, f'-NoProfile -NonInteractive -EncodedCommand {code}', timeout=120)
        if rc:
            raise GuestError(f'dossier {DOSSIER_WIN} refusé : {WIN_REFUS.get(rc, f"code {rc}")}')
        return
    d = DOSSIER_LINUX
    rc = conn.guest_run(vm, auth, '/bin/sh', f'-c "umask 077; [ ! -L {d} ] && mkdir -p {d} && chown 0:0 {d} && chmod 700 {d} '
                                             f'&& rm -f {d}/etape.sh {d}/etape.log"', timeout=60)
    if rc:
        raise GuestError(f'dossier {d} refusé (code {rc}) : compte root attendu, et un vrai dossier à cet endroit')


def _journal(conn, vm, auth, chemin: str) -> str:
    """Fin du journal d'une étape. Il est écrit dans la machine migrée, qui en choisit la taille : lecture bornée, et une
    coupe est toujours dite."""
    try:
        b, lus, entier = conn.guest_journal(vm, auth, chemin, JOURNAL)
    except Exception as e:  # noqa: BLE001 - journal illisible : on garde le code retour
        return f'(journal illisible : {e})'
    txt = b.decode('utf-8', errors='replace')
    if not entier:
        return f'(journal trop long : lecture arrêtée à {lus} octets, début omis)\n{txt}'
    return f'(journal tronqué : {len(b)} derniers octets sur {lus})\n{txt}' if lus > len(b) else txt


def _run_vmware(conn, vm, auth, script: str, windows: bool, timeout: int = 1800) -> tuple[int, str]:
    """Le dossier de travail est déjà sûr (dossier_sur)."""
    if windows:
        path, out = rf'{DOSSIER_WIN}\etape.ps1', rf'{DOSSIER_WIN}\etape.log'
        conn.guest_upload(vm, auth, path, script.encode('utf-8-sig'))
        rc = conn.guest_run(vm, auth, r'C:\Windows\System32\cmd.exe',
                            f'/c "{POWERSHELL} -NoProfile -ExecutionPolicy Bypass -File "{path}" > "{out}" 2>&1"',
                            timeout=timeout)
    else:
        path, out = f'{DOSSIER_LINUX}/etape.sh', f'{DOSSIER_LINUX}/etape.log'
        conn.guest_upload(vm, auth, path, script.encode())
        rc = conn.guest_run(vm, auth, '/bin/sh', f'-c "sh {path} > {out} 2>&1"', timeout=timeout)
    return rc, _journal(conn, vm, auth, out)


def _lignes(txt: str) -> list[str]:
    """Lignes utiles : barres de progression (\r) réduites à leur dernier état, caractères de commande retirés, 500
    caractères au plus par ligne."""
    l = [''.join(c for c in x.rsplit('\r', 1)[-1][:500] if c.isprintable()).strip() for x in txt.split('\n')]
    return [x for x in l if x and not x.startswith(('(Lecture de la base', '(Reading database'))]


def prepare_source(conn, vm, user: str, password: str, log) -> dict:
    """Prépare la VM source (allumée, VMware Tools actifs) pour démarrer sur Proxmox VE ; idempotent."""
    wait_tools(vm)
    auth = conn.guest_auth(user, password)
    if is_windows(vm):
        p = tools_path()
        if not os.path.exists(p):
            raise GuestError(f'virtio-win-guest-tools.exe absent de l\'appliance ({p}) : le déposer depuis '
                             'Administration › Outils invités')
        dossier_sur(conn, vm, auth, True)
        with open(p, 'rb') as f:
            conn.guest_upload(vm, auth, rf'{DOSSIER_WIN}\virtio-win-guest-tools.exe', f.read())
        conn.guest_upload(vm, auth, rf'{DOSSIER_WIN}\plateforme.ps1', WIN_PLATFORM.encode('utf-8-sig'))
        log('Windows : virtio-win, vioscsi au démarrage, tâche kigrate-plateforme')
        rc, txt = _run_vmware(conn, vm, auth, WIN_PREP, True, timeout=1800)
        if rc != 0:
            raise GuestError(f'préparation Windows en échec ({rc}) : {txt[-800:]}')
        try:
            res = json.loads([l for l in txt.strip().splitlines() if l.startswith('{')][-1])
        except (IndexError, ValueError):
            raise GuestError(f'préparation Windows : résultat absent du journal : {txt[-800:]}') from None
        res['os'] = 'windows'
        return res
    log('Linux : initramfs VirtIO, qemu-guest-agent, EFI de secours, noms d\'interface par MAC')
    dossier_sur(conn, vm, auth, False)
    rc, txt = _run_vmware(conn, vm, auth, LINUX_PREP, False, timeout=1800)
    if rc != 0:
        raise GuestError(f'préparation Linux en échec ({rc}) : {txt[-800:]}')
    lignes = _lignes(txt)
    if len(lignes) > LIGNES:
        log(f'journal de l\'invité : {LIGNES} dernières lignes sur {len(lignes)}')
    for l in lignes[-LIGNES:]:
        log('  ' + l)
    return {'os': 'linux', 'log': '\n'.join(lignes[-40:])}


# ---------------------------------------------------------------------------------------------- cible Proxmox
def wait_agent(pve, vmid: int, timeout: int = 600) -> float:
    t0 = time.time()
    while not pve.agent_ping(vmid):
        if time.time() - t0 > timeout:
            raise GuestError(f'VM {vmid} : qemu-guest-agent ne répond pas après {timeout} s')
        time.sleep(2)
    return time.time() - t0


def windows_apply_network(pve, vmid: int) -> str:
    """Exécute tout de suite la tâche kigrate-plateforme (elle tourne aussi au démarrage) ; renvoie son journal."""
    r = pve.agent_exec(vmid, ['powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
                              rf'{DOSSIER_WIN}\plateforme.ps1'], timeout=300)
    return (r.get('out') or '') + (r.get('err') or '')


def guest_ips(pve, vmid: int) -> list[dict]:
    try:
        res = pve.agent(vmid, 'network-get-interfaces', 'GET')
    except Exception:  # noqa: BLE001 - agent pas encore prêt
        return []
    out = []
    for i in (res or {}).get('result', []):
        for a in i.get('ip-addresses') or []:
            if a.get('ip-address-type') == 'ipv4' and not a['ip-address'].startswith('127.'):
                out.append({'iface': i.get('name'), 'mac': (i.get('hardware-address') or '').lower(),
                            'ip': a['ip-address'], 'prefix': a.get('prefix')})
    return out


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()
