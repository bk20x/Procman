import std/[os, posix, strutils, strformat, terminal, algorithm]
import psutil


const VERSION = "0.1.0"

const SYS_pidfd_open = 434.clong 

proc c_pidfd_open(sys_num: clong; pid: Pid; flags: cuint): cint 
  {.importc: "syscall", header: "<unistd.h>".}

proc getProcessHandle(pid: int): cint {.raises: [].} =
  let pid = Pid(pid)
  return c_pidfd_open(SYS_pidfd_open, pid, cuint(0))

proc getProcessNameByPid(pid: int): string {.raises: [].} =
  let commPath = "/proc" / $pid / "comm"
  if fileExists(commPath):
    try: return readFile(commPath).strip()
    except IOError: return "<terminated>"
  else: return "<Access Denied>"

proc getProcessBinaryPath(pid: int): string {.raises: [].} =
  let exePath = "/proc" / $pid / "exe"
  try:
    if symlinkExists(exePath):
      return expandSymlink(exePath)
    else:
      return "<Access Denied>"
  except OSError, IOError:
    return "<Unknown>"

type
  AppState = enum
    StateListNav,
    StateInspectProcess,
    StateKillProcess,
    StateExit

  ProcessInfo = object
    pid:          int
    handle:       cint
    name:         string
    pathToBinary: string
    hasHandle:    bool

  ConsoleContext = object
    state: AppState
    allProcesses: seq[ProcessInfo]
    filteredIdxs: seq[int] # Indices mapping into allProcesses
    cursor: int
    scrollOffset: int
    selectedPid: int
    searchFilter: string

    
proc refreshProcessList(ctx: var ConsoleContext) =
  ctx.allProcesses.setLen(0)
  for pid in pids():
    let
      name        = getProcessNameByPid(pid)
      procHandle  = getProcessHandle(pid)
      binaryName  = getProcessBinaryPath(pid)
      validHandle = procHandle >= 0
    if validHandle: discard close(procHandle)
    ctx.allProcesses.add ProcessInfo(pid:          pid,
                                     name:         name,
                                     handle:       procHandle,
                                     pathToBinary: binaryName,
                                     hasHandle:    validHandle)
  ctx.allProcesses.sort do (x, y: ProcessInfo) -> int: cmp(x.pid, y.pid)
  
proc applyFilter(ctx: var ConsoleContext) =
  ctx.filteredIdxs.setLen(0)
  let query = ctx.searchFilter.toLowerAscii()
  for i, p in ctx.allProcesses:
    if query == "" or query in p.name.toLowerAscii() or query in $p.pid:
      ctx.filteredIdxs.add(i)
  
  # bounds correction after shift
  if ctx.cursor >= ctx.filteredIdxs.len:
    ctx.cursor = max(0, ctx.filteredIdxs.len - 1)
  if ctx.scrollOffset >= ctx.filteredIdxs.len:
    ctx.scrollOffset = 0

proc renderInterface(ctx: ConsoleContext) =
  eraseScreen()
  setCursorPos(0, 0)
  
  styledEcho fgCyan, "=========================================================================================="
  styledEcho fgCyan, " Procman [{VERSION}]".fmt
  styledEcho fgCyan, "=========================================================================================="
  styledEcho fgWhite, " Controls: [↑/↓] Move | [PgUp/PgDn] Jump | [/] Filter | [R] Refresh"
  styledEcho fgWhite, "           [Enter] Inspect | [K] Kill Process | [Esc/Q] Exit"
  styledEcho fgCyan, "------------------------------------------------------------------------------------------"
  styledEcho fgMagenta, " Active Filter: ", if ctx.searchFilter == "": "<None>" else: ctx.searchFilter
  styledEcho fgCyan, "------------------------------------------------------------------------------------------"
  
  const
    hPid  = "PID".alignLeft(8)
    hAcc  = "Access".alignLeft(10)
    hName = "Process Name".alignLeft(20)
    hPath = "Binary"
  styledEcho fgWhite, styleBright, fmt"   {hPid} | {hAcc} | {hName} | {hPath}"
  styledEcho fgCyan, "------------------------------------------------------------------------------------------"

  let
    termWidth  = terminalWidth()
    termHeight = terminalHeight()
    maxVisibleRows = if termHeight > 12: termHeight - 12 else: 15
  
  if ctx.filteredIdxs.len == 0:
    styledEcho fgYellow, "\n    [!] No processes matching filter."
    return

  let endIdx = min(ctx.scrollOffset + maxVisibleRows, ctx.filteredIdxs.len)
  for viewIdx in ctx.scrollOffset ..< endIdx:
    let
      procIdx     = ctx.filteredIdxs[viewIdx]
      process     = ctx.allProcesses[procIdx]
      isSelected  = (viewIdx == ctx.cursor)
      accessStr   = if process.hasHandle: "SUCCESS" else: "DENIED"
      accessColor = if process.hasHandle: fgGreen else: fgYellow
    

    var displayName = process.name
    if displayName.len > 20:
      displayName = displayName[0..16] & "..." 

    # Prefix (3) + PID (8) + Sep (3) + Access (10) + Sep (3) + Name (20) + Sep (3) = 50 ?
    let reservedWidth = 50
    let maxPathWidth  = max(10, termWidth - reservedWidth - 2)
    
    var pathStr = process.pathToBinary
    if pathStr.len > maxPathWidth:
      pathStr = "..." & pathStr[^(maxPathWidth - 3) .. ^1]

    if isSelected:
      stdout.write " > "
    else:
      stdout.write "   "

    if isSelected:
      let fullRowText = fmt"{process.pid:<8} | {accessStr:<10} | {displayName:<24} | {pathStr}"
      stdout.styledWrite(bgWhite, fgBlack, fullRowText, "\n")
    else:
      let pidPart = fmt"{process.pid:<8} | "
      let namePathPart = fmt" | {displayName:<24} | {pathStr}"
      
      stdout.write pidPart
      stdout.styledWrite(accessColor, fmt"{accessStr:<10}")
      stdout.writeLine namePathPart

  styledEcho fgCyan, "------------------------------------------------------------------------------------------"
  echo fmt" Showing {ctx.filteredIdxs.len} / {ctx.allProcesses.len} processes (Row {ctx.cursor + 1})"

# Subscreens
proc runInspectModal(pinfo: ProcessInfo) =
  showCursor()
  eraseScreen()
  setCursorPos(0, 0)
  styledEcho fgBlue, "================================================"
  styledEcho fgBlue, "           PROCESS INSPECTION RESULTS           "
  styledEcho fgBlue, "================================================"
  
  let running = kill(Pid(pinfo.pid), 0) == 0

  echo " Process ID:        ", pinfo.pid
  echo " Process Name:      ", pinfo.name
  echo " Binary  Path:      ", pinfo.pathToBinary
  echo " Status (Signal 0): ", if running: "ACTIVE" else: "INACTIVE/ZOMBIE"
  
  if pinfo.handle >= 0:
    styledEcho fgGreen, " pidfd_open status: SUCCESS (Native FD: ", $pinfo.handle, ")"
    discard close(pinfo.handle)
  else:
    styledEcho fgRed, " pidfd_open status: DENIED (Insufficient Privileges)"
    
  styledEcho fgBlue, "================================================"
  stdout.write "\nPress any key to return to lists..."
  discard getch()
  hideCursor()

  
proc runKillModal(pinfo: ProcessInfo): bool =
  showCursor()
  eraseScreen()
  setCursorPos(0, 0)
  styledEcho fgRed, "================================================"
  styledEcho fgRed, "          TERMINATE PROCESS          "
  styledEcho fgRed, "================================================"
  echo " Target PID: {pinfo.pid}".fmt
  echo " Target Name: {pinfo.name}".fmt
  styledEcho fgRed, "================================================"
  
  stdout.write "\nConfirm (Y/N): "
  let confirm = stdin.readLine().strip().toLowerAscii()
  if confirm != "y":
    echo "[*] Aborted."
    sleep(800)
    hideCursor()
    return false

  if kill(Pid(pinfo.pid), 0) != 0:
    styledEcho fgRed, "[-] Target process context dropped."
  else:
    if kill(Pid(pinfo.pid), SIGTERM) == 0:
      styledEcho fgGreen, "[+] SIGTERM successfully sent to PID {pinfo.pid}.".fmt
    else:
      styledEcho fgYellow, "[!] SIGTERM failed. Sending SIGKILL..."
      if kill(Pid(pinfo.pid), SIGKILL) == 0:
        styledEcho fgGreen, "[+] Process {pinfo.pid} terminated with SIGKILL.".fmt
      else:
        styledEcho fgRed, "[-] Execution failed (Operation not permitted)."
        
  sleep(1500)
  hideCursor()
  return true

proc promptSearchFilter(ctx: var ConsoleContext) =
  showCursor()
  setCursorPos(0, 6)
  stdout.write "\e[2K" # clear current line
  
  stdout.styledWrite(fgMagenta, " Active Filter: ")
  let newFilter = stdin.readLine().strip()
  
  ctx.searchFilter = newFilter
  ctx.cursor = 0
  ctx.scrollOffset = 0
  ctx.applyFilter()
  hideCursor()

proc runApp() =
  hideCursor()
  var ctx = ConsoleContext(state: AppState.StateListNav,
                           cursor:       0,
                           scrollOffset: 0,
                           searchFilter: "")
  
  ctx.refreshProcessList()
  ctx.applyFilter()
  
  while ctx.state != AppState.StateExit:
    ctx.renderInterface()    
    let ch = getch()
    
    # Kbd Ctrls [For Esc seqs]
    if ch == '\e': 
      let nextCh = getch()
      if nextCh == '[':
        let arrowKey = getch()
        case arrowKey
        of 'A': # Up Arrow
          if ctx.cursor > 0:
            dec ctx.cursor
            if ctx.cursor < ctx.scrollOffset: ctx.scrollOffset = ctx.cursor
        of 'B': # Down Arrow
          if ctx.cursor < ctx.filteredIdxs.len - 1:
            inc ctx.cursor
            let termHeight = terminalHeight()
            let maxVisibleRows = if termHeight > 12: termHeight - 12 else: 15
            if ctx.cursor >= ctx.scrollOffset + maxVisibleRows:
              inc ctx.scrollOffset
        of '5': # Page Up 
          if getch() == '~':
            ctx.cursor = max(0, ctx.cursor - 10)
            ctx.scrollOffset = max(0, ctx.scrollOffset - 10)
        of '6': # Page Down 
          if getch() == '~':
            ctx.cursor = min(max(0, ctx.filteredIdxs.len - 1), ctx.cursor + 10)
            ctx.scrollOffset = min(max(0, ctx.filteredIdxs.len - 1), ctx.scrollOffset + 10)
        else: discard
      elif nextCh == '\e': # 
        ctx.state = AppState.StateExit

    # Kbd Ctrls [Actions]
    elif ch in {'q', 'Q'}:
      ctx.state = AppState.StateExit
    elif ch in {'r', 'R'}:
      ctx.refreshProcessList()
      ctx.applyFilter()
    elif ch == '/':
      ctx.promptSearchFilter()
    elif ch == '\c' or ch == '\L': # Enter keys mapping
      if ctx.filteredIdxs.len > 0:
        template targetProc:untyped = ctx.allProcesses[ctx.filteredIdxs[ctx.cursor]]
        runInspectModal(targetProc)
    elif ch in {'k', 'K'}:
      if ctx.filteredIdxs.len > 0:
        template targetProc:untyped = ctx.allProcesses[ctx.filteredIdxs[ctx.cursor]]
        if runKillModal(targetProc):
          ctx.refreshProcessList()
          ctx.applyFilter()

  showCursor()
  eraseScreen()
  setCursorPos(0, 0)

when isMainModule:
  runApp()
