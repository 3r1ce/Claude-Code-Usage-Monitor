# WinEvent tracer for menu / foreground events (Claude Code Usage Monitor issue #234, PR #252).
#
# Hooks, out of context, EVENT_SYSTEM_FOREGROUND (0x0003), MENUSTART (0x0004), MENUEND (0x0005),
# MENUPOPUPSTART (0x0006) and MENUPOPUPEND (0x0007) for every process on the desktop and writes
# one line per event:
#
#   <UTC time, ms> <EVENT> keys=<L|-><R|-><K|-> cur=<x>,<y> hwnd=0x<hwnd> cls=<class> pid=<pid> exe=<name> [(submenu)]
#
# keys: L = left mouse button down, R = right mouse button down, K = any keyboard key down
# (GetAsyncKeyState at the moment the event is delivered). "(submenu)" marks a popup that
# starts or ends while another popup menu is already open.
#
# Use:
#   powershell -ExecutionPolicy Bypass -File tracer.ps1 -OutFile trace.txt [-Seconds 60]
#     traces until Ctrl+C, or for -Seconds, or until the file given by -StopFile exists.
#   . .\tracer.ps1 -DefineOnly
#     only defines [WinEventTrace.Tracer] (Start / Mark / Stop) for use from a test driver.
#
# Windows PowerShell 5.1. No module, no admin rights, nothing installed.
param(
    [string]$OutFile = "$PWD\winevent-trace.txt",
    [int]$Seconds = 0,
    [string]$StopFile = '',
    [switch]$DefineOnly
)

if (-not ('WinEventTrace.Tracer' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace WinEventTrace
{
    public static class Tracer
    {
        delegate void WinEventProc(IntPtr hook, uint evt, IntPtr hwnd, int idObject, int idChild, uint thread, uint time);

        [DllImport("user32.dll")] static extern IntPtr SetWinEventHook(uint eventMin, uint eventMax, IntPtr mod, WinEventProc proc, uint pid, uint tid, uint flags);
        [DllImport("user32.dll")] static extern bool UnhookWinEvent(IntPtr hook);
        [DllImport("user32.dll")] static extern int GetMessage(out MSG msg, IntPtr hwnd, uint min, uint max);
        [DllImport("user32.dll")] static extern bool TranslateMessage(ref MSG msg);
        [DllImport("user32.dll")] static extern IntPtr DispatchMessage(ref MSG msg);
        [DllImport("user32.dll")] static extern bool PostThreadMessage(uint tid, uint msg, IntPtr w, IntPtr l);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr hwnd, StringBuilder text, int max);
        [DllImport("user32.dll")] static extern bool GetCursorPos(out POINT p);
        [DllImport("user32.dll")] static extern short GetAsyncKeyState(int vk);
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
        [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();

        [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X; public int Y; }
        [StructLayout(LayoutKind.Sequential)] struct MSG { public IntPtr hwnd; public uint message; public IntPtr wParam; public IntPtr lParam; public uint time; public POINT pt; }

        const uint EVENT_SYSTEM_FOREGROUND = 0x0003;
        const uint EVENT_SYSTEM_MENUPOPUPEND = 0x0007;
        const uint WINEVENT_OUTOFCONTEXT = 0x0000;
        const uint WM_QUIT = 0x0012;

        static readonly object gate = new object();
        static StreamWriter writer;
        static Thread pump;
        static uint pumpThreadId;
        static WinEventProc callback;   // keeps the delegate alive while hooked
        static int openPopups;
        static readonly ManualResetEvent ready = new ManualResetEvent(false);

        public static void Start(string path)
        {
            lock (gate)
            {
                writer = new StreamWriter(new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.ReadWrite), new UTF8Encoding(false));
                writer.AutoFlush = true;
                openPopups = 0;
            }
            ready.Reset();
            pump = new Thread(Pump);
            pump.IsBackground = true;
            pump.Start();
            ready.WaitOne(5000);
        }

        public static void Stop()
        {
            if (pump != null)
            {
                PostThreadMessage(pumpThreadId, WM_QUIT, IntPtr.Zero, IntPtr.Zero);
                pump.Join(3000);
                pump = null;
            }
            lock (gate) { if (writer != null) { writer.Dispose(); writer = null; } }
        }

        // A comment line from the test driver, in the same file and on the same clock.
        public static void Mark(string text)
        {
            lock (gate) { if (writer != null) writer.WriteLine(Stamp() + " # " + text); }
        }

        static string Stamp() { return DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"); }

        static void Pump()
        {
            pumpThreadId = GetCurrentThreadId();
            callback = OnEvent;
            IntPtr hook = SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_MENUPOPUPEND, IntPtr.Zero, callback, 0, 0, WINEVENT_OUTOFCONTEXT);
            Mark(hook == IntPtr.Zero ? "SetWinEventHook FAILED" : "hooked events 0x0003-0x0007, WINEVENT_OUTOFCONTEXT, all processes");
            ready.Set();
            MSG msg;
            while (GetMessage(out msg, IntPtr.Zero, 0, 0) > 0)
            {
                TranslateMessage(ref msg);
                DispatchMessage(ref msg);
            }
            if (hook != IntPtr.Zero) UnhookWinEvent(hook);
            Mark("unhooked");
        }

        static void OnEvent(IntPtr hook, uint evt, IntPtr hwnd, int idObject, int idChild, uint thread, uint time)
        {
            string stamp = Stamp();
            string name;
            switch (evt)
            {
                case 0x0003: name = "FOREGROUND"; break;
                case 0x0004: name = "MENUSTART"; break;
                case 0x0005: name = "MENUEND"; break;
                case 0x0006: name = "MENUPOPUPSTART"; break;
                case 0x0007: name = "MENUPOPUPEND"; break;
                default: return;
            }

            bool left = (GetAsyncKeyState(0x01) & 0x8000) != 0;
            bool right = (GetAsyncKeyState(0x02) & 0x8000) != 0;
            bool key = false;
            for (int vk = 0x08; vk <= 0xFE && !key; vk++)
            {
                if ((GetAsyncKeyState(vk) & 0x8000) != 0) key = true;
            }
            POINT cursor;
            GetCursorPos(out cursor);

            StringBuilder cls = new StringBuilder(256);
            GetClassName(hwnd, cls, cls.Capacity);
            uint pid;
            GetWindowThreadProcessId(hwnd, out pid);
            string exe = "?";
            try { exe = Process.GetProcessById((int)pid).ProcessName; } catch { }

            string note = "";
            if (evt == 0x0006) { if (openPopups > 0) note = " (submenu)"; openPopups++; }
            else if (evt == 0x0007) { openPopups = Math.Max(0, openPopups - 1); if (openPopups > 0) note = " (submenu)"; }
            else if (evt == 0x0005) { openPopups = 0; }

            string line = String.Format("{0} {1,-14} keys={2}{3}{4} cur={5},{6} hwnd=0x{7:X} cls={8} pid={9} exe={10}{11}",
                stamp, name, left ? "L" : "-", right ? "R" : "-", key ? "K" : "-",
                cursor.X, cursor.Y, hwnd.ToInt64(), cls.Length == 0 ? "(none)" : cls.ToString(), pid, exe, note);
            lock (gate) { if (writer != null) writer.WriteLine(line); }
        }
    }
}
'@
}

if ($DefineOnly) { return }

[WinEventTrace.Tracer]::Start($OutFile)
Write-Host "Tracing to $OutFile. Ctrl+C to stop."
$began = Get-Date
try {
    while ($true) {
        Start-Sleep -Milliseconds 200
        if ($Seconds -gt 0 -and ((Get-Date) - $began).TotalSeconds -ge $Seconds) { break }
        if ($StopFile -and (Test-Path -LiteralPath $StopFile)) { break }
    }
}
finally {
    [WinEventTrace.Tracer]::Stop()
}
