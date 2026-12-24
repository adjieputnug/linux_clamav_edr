#!/usr/bin/env python3
"""
Linux ClamAV EDR - Desktop Control Center & System Tray
Repository : https://github.com/adjieputnug/linux_clamav_edr
License    : MIT License (see LICENSE)
Upstream   : ClamAV (https://www.clamav.net/, GPL-2.0) | PyQt5 / Qt (GPL-3.0)
"""

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

try:
    from PyQt5.QtCore import QProcess, Qt, QTimer
    from PyQt5.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap
    from PyQt5.QtWidgets import (
        QAction,
        QApplication,
        QCheckBox,
        QComboBox,
        QFileDialog,
        QFrame,
        QGroupBox,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QListWidget,
        QMainWindow,
        QMenu,
        QMessageBox,
        QPlainTextEdit,
        QPushButton,
        QSystemTrayIcon,
        QTableWidget,
        QTableWidgetItem,
        QTabWidget,
        QVBoxLayout,
        QWidget,
    )
    QT_VERSION = 5
except ImportError:
    from PyQt6.QtCore import QProcess, Qt, QTimer
    from PyQt6.QtGui import QAction, QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap
    from PyQt6.QtWidgets import (
        QApplication,
        QCheckBox,
        QComboBox,
        QFileDialog,
        QFrame,
        QGroupBox,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QListWidget,
        QMainWindow,
        QMenu,
        QMessageBox,
        QPlainTextEdit,
        QPushButton,
        QSystemTrayIcon,
        QTableWidget,
        QTableWidgetItem,
        QTabWidget,
        QVBoxLayout,
        QWidget,
    )
    QT_VERSION = 6


def qt_enum(cls, name):
    return getattr(cls, name)


def resolve_cmd(name: str) -> str:
    local_bin = Path.home() / ".local" / "bin" / name
    usr_local = Path("/usr/local/bin") / name
    if usr_local.is_file() and os.access(usr_local, os.X_OK):
        return str(usr_local)
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    found = shutil.which(name)
    return found or str(usr_local)


def load_env_config() -> dict:
    env = {
        "CLAMD_CONF": "",
        "CLAMD_SOCK": "",
        "CLAMD_SERVICE": "",
        "FRESHCLAM_SERVICE": "",
        "CLAMONACC_SERVICE": "clamav-clamonacc.service",
        "WATCHER_SERVICE": "clam-watcher.service",
        "CLEANUP_TIMER": "clam-cleanup.timer",
    }
    env_file = Path("/etc/clamav-edr.env")
    if env_file.is_file():
        try:
            for line in env_file.read_text(errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                v = v.strip().strip('"').strip("'")
                if k in env and v:
                    env[k] = v
        except OSError:
            pass

    if not env["CLAMD_CONF"]:
        for candidate in ("/etc/clamd.d/scan.conf", "/etc/clamav/clamd.conf", "/etc/clamd.conf"):
            if Path(candidate).is_file():
                env["CLAMD_CONF"] = candidate
                break

    if not env["CLAMD_SOCK"]:
        for candidate in ("/run/clamd.scan/clamd.sock", "/run/clamav/clamd.ctl", "/run/clamav/clamd.sock"):
            if Path(candidate).exists():
                env["CLAMD_SOCK"] = candidate
                break

    if not env["CLAMD_SERVICE"]:
        for unit in ("clamd@scan.service", "clamav-daemon.service", "clamd.service"):
            if unit_exists(unit):
                env["CLAMD_SERVICE"] = unit
                break
        if not env["CLAMD_SERVICE"]:
            env["CLAMD_SERVICE"] = "clamd@scan.service"

    if not env["FRESHCLAM_SERVICE"]:
        for unit in ("clamav-freshclam.service", "freshclam.service"):
            if unit_exists(unit):
                env["FRESHCLAM_SERVICE"] = unit
                break
        if not env["FRESHCLAM_SERVICE"]:
            env["FRESHCLAM_SERVICE"] = "clamav-freshclam.service"

    return env


def unit_exists(unit: str) -> bool:
    res = subprocess.run(
        ["systemctl", "list-unit-files", unit, "--no-legend"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return bool(res.stdout.strip())


def get_unit_state(unit: str) -> str:
    res = subprocess.run(
        ["systemctl", "is-active", unit],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    state = res.stdout.strip()
    return state if state else "inactive"


def make_shield_icon(state: str) -> QIcon:
    """Draw a crisp vector shield icon for tray & window."""
    pixmap = QPixmap(64, 64)
    pixmap.fill(Qt.GlobalColor.transparent if QT_VERSION == 6 else Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing if QT_VERSION == 6 else QPainter.Antialiasing)

    if state == "protected":
        fill = QColor("#22c55e")
        border = QColor("#14532d")
    elif state == "partial":
        fill = QColor("#f59e0b")
        border = QColor("#78350f")
    else:
        fill = QColor("#ef4444")
        border = QColor("#7f1d1d")

    path = QPainterPath()
    path.moveTo(32, 4)
    path.lineTo(56, 14)
    path.quadTo(56, 42, 32, 60)
    path.quadTo(8, 42, 8, 14)
    path.closeSubpath()

    painter.setPen(QPen(border, 3))
    painter.setBrush(fill)
    painter.drawPath(path)

    white_pen = QPen(QColor("#ffffff"), 5)
    cap = Qt.PenCapStyle.RoundCap if QT_VERSION == 6 else Qt.RoundCap
    join = Qt.PenJoinStyle.RoundJoin if QT_VERSION == 6 else Qt.RoundJoin
    white_pen.setCapStyle(cap)
    white_pen.setJoinStyle(join)
    painter.setPen(white_pen)

    if state == "protected":
        painter.drawLine(21, 33, 29, 41)
        painter.drawLine(29, 41, 44, 24)
    elif state == "partial":
        painter.drawLine(32, 21, 32, 35)
        painter.drawPoint(32, 44)
    else:
        painter.drawLine(23, 24, 41, 42)
        painter.drawLine(41, 24, 23, 42)

    painter.end()
    return QIcon(pixmap)


class ClamAVEDRWindow(QMainWindow):
    def __init__(self, start_in_tray: bool = False):
        super().__init__()
        self.env = load_env_config()
        self.setWindowTitle("Linux ClamAV EDR — Security Control Center")
        self.resize(920, 640)

        self.active_proc = None
        self.scan_proc = None
        self.quarantine_proc = None
        self.tray_notified_minimize = False
        self.last_protection_state = "unknown"

        self._build_ui()
        self._build_tray()

        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self.refresh_status)
        self.refresh_timer.start(5000)

        self.refresh_status()
        self.load_exclusions()
        self.load_logs()

        if start_in_tray and QSystemTrayIcon.isSystemTrayAvailable():
            self.hide()
        else:
            self.show()

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(10)

        # Header banner
        self.banner = QFrame()
        self.banner.setFrameShape(QFrame.Shape.StyledPanel if QT_VERSION == 6 else QFrame.StyledPanel)
        banner_layout = QHBoxLayout(self.banner)
        self.banner_title = QLabel("Checking ClamAV EDR status...")
        title_font = QFont()
        title_font.setPointSize(13)
        title_font.setBold(True)
        self.banner_title.setFont(title_font)
        self.banner_sub = QLabel("")
        banner_text = QVBoxLayout()
        banner_text.addWidget(self.banner_title)
        banner_text.addWidget(self.banner_sub)
        banner_layout.addLayout(banner_text)
        banner_layout.addStretch()

        self.btn_quick_start = QPushButton("Start Protection")
        self.btn_quick_start.clicked.connect(self.action_start_all)
        self.btn_quick_stop = QPushButton("Stop Protection")
        self.btn_quick_stop.clicked.connect(self.action_stop_all)
        banner_layout.addWidget(self.btn_quick_start)
        banner_layout.addWidget(self.btn_quick_stop)
        root.addWidget(self.banner)

        # Tabs
        self.tabs = QTabWidget()
        root.addWidget(self.tabs)

        self.tabs.addTab(self._build_dashboard_tab(), "Dashboard")
        self.tabs.addTab(self._build_scanner_tab(), "Manual Scanner")
        self.tabs.addTab(self._build_quarantine_tab(), "Quarantine")
        self.tabs.addTab(self._build_logs_tab(), "Live Logs")
        self.tabs.addTab(self._build_exclusions_tab(), "Exclusions")

        self.status_bar_label = QLabel("Ready")
        self.statusBar().addWidget(self.status_bar_label)

    def _build_dashboard_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.service_table = QTableWidget(5, 3)
        self.service_table.setHorizontalHeaderLabels(["Layer / Component", "Systemd Unit", "Status"])
        header = self.service_table.horizontalHeader()
        mode_stretch = QHeaderView.ResizeMode.Stretch if QT_VERSION == 6 else QHeaderView.Stretch
        header.setSectionResizeMode(0, mode_stretch)
        header.setSectionResizeMode(1, mode_stretch)
        header.setSectionResizeMode(2, mode_stretch)
        edit_trig = QTableWidget.EditTrigger.NoEditTriggers if QT_VERSION == 6 else QTableWidget.NoEditTriggers
        self.service_table.setEditTriggers(edit_trig)
        layout.addWidget(self.service_table)

        btn_row = QHBoxLayout()
        btn_refresh = QPushButton("Refresh Status")
        btn_refresh.clicked.connect(self.refresh_status)
        btn_restart = QPushButton("Restart Services")
        btn_restart.clicked.connect(self.action_restart_all)
        btn_update = QPushButton("Update Virus Signatures (freshclam)")
        btn_update.clicked.connect(self.action_update_db)
        btn_row.addWidget(btn_refresh)
        btn_row.addWidget(btn_restart)
        btn_row.addWidget(btn_update)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        info_box = QGroupBox("Active Configuration")
        info_layout = QVBoxLayout(info_box)
        self.config_info_label = QLabel(
            f"Config: {self.env['CLAMD_CONF'] or 'Not found'}   |   "
            f"Socket: {self.env['CLAMD_SOCK'] or 'Auto'}   |   "
            f"Quarantine: {Path.home() / 'clamav_quarantine'}   |   "
            f"Restored: {Path.home() / 'clamav_restored'}"
        )
        self.config_info_label.setWordWrap(True)
        info_layout.addWidget(self.config_info_label)
        layout.addWidget(info_box)

        self.dash_output = QPlainTextEdit()
        self.dash_output.setReadOnly(True)
        self.dash_output.setMaximumHeight(160)
        self.dash_output.setPlaceholderText("Command output (start/stop/freshclam) will appear here...")
        layout.addWidget(self.dash_output)

        return tab

    def _build_scanner_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        top = QHBoxLayout()
        self.scan_target_label = QLabel(str(Path.home() / "Downloads"))
        self.scan_target_label.setFrameShape(QFrame.Shape.Box if QT_VERSION == 6 else QFrame.Box)
        self.scan_target_label.setMargin(6)

        btn_pick_file = QPushButton("Select File...")
        btn_pick_file.clicked.connect(self.pick_scan_file)
        btn_pick_dir = QPushButton("Select Folder...")
        btn_pick_dir.clicked.connect(self.pick_scan_folder)
        self.btn_run_scan = QPushButton("Start Scan")
        self.btn_run_scan.clicked.connect(self.run_manual_scan)
        self.btn_cancel_scan = QPushButton("Cancel")
        self.btn_cancel_scan.setEnabled(False)
        self.btn_cancel_scan.clicked.connect(self.cancel_manual_scan)

        top.addWidget(QLabel("Target:"))
        top.addWidget(self.scan_target_label, 1)
        top.addWidget(btn_pick_file)
        top.addWidget(btn_pick_dir)
        top.addWidget(self.btn_run_scan)
        top.addWidget(self.btn_cancel_scan)
        layout.addLayout(top)

        self.scan_output = QPlainTextEdit()
        self.scan_output.setReadOnly(True)
        self.scan_output.setPlaceholderText("Select a file or folder and click 'Start Scan'...")
        layout.addWidget(self.scan_output)

        return tab

    def _build_quarantine_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        note = QLabel(
            "Quarantined files are stored encrypted (ZIP password: infected) inside "
            f"{Path.home() / 'clamav_quarantine'} (root-only). "
            "Listing, restoring, or deleting items prompts for admin authentication."
        )
        note.setWordWrap(True)
        layout.addWidget(note)

        self.quarantine_table = QTableWidget(0, 3)
        self.quarantine_table.setHorizontalHeaderLabels(["Quarantined Archive", "Size", "Quarantined At"])
        header = self.quarantine_table.horizontalHeader()
        mode_stretch = QHeaderView.ResizeMode.Stretch if QT_VERSION == 6 else QHeaderView.Stretch
        header.setSectionResizeMode(0, mode_stretch)
        header.setSectionResizeMode(1, mode_stretch)
        header.setSectionResizeMode(2, mode_stretch)
        sel_row = QTableWidget.SelectionBehavior.SelectRows if QT_VERSION == 6 else QTableWidget.SelectRows
        self.quarantine_table.setSelectionBehavior(sel_row)
        edit_trig = QTableWidget.EditTrigger.NoEditTriggers if QT_VERSION == 6 else QTableWidget.NoEditTriggers
        self.quarantine_table.setEditTriggers(edit_trig)
        layout.addWidget(self.quarantine_table)

        btn_row = QHBoxLayout()
        btn_load = QPushButton("Load Quarantine List")
        btn_load.clicked.connect(self.load_quarantine_list)
        btn_restore = QPushButton("Restore Selected to ~/clamav_restored")
        btn_restore.clicked.connect(self.restore_selected_quarantine)
        btn_delete = QPushButton("Delete Selected Permanently")
        btn_delete.clicked.connect(self.delete_selected_quarantine)
        btn_row.addWidget(btn_load)
        btn_row.addWidget(btn_restore)
        btn_row.addWidget(btn_delete)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        return tab

    def _build_logs_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        controls = QHBoxLayout()
        self.log_source = QComboBox()
        self.log_source.addItems([
            "All ClamAV EDR Units",
            self.env["CLAMD_SERVICE"],
            self.env["CLAMONACC_SERVICE"],
            self.env["WATCHER_SERVICE"],
            self.env["FRESHCLAM_SERVICE"],
        ])
        self.log_lines = QComboBox()
        self.log_lines.addItems(["100", "300", "500"])
        self.log_threats_only = QCheckBox("Threats Only (FOUND)")
        btn_refresh = QPushButton("Refresh Logs")
        btn_refresh.clicked.connect(self.load_logs)

        controls.addWidget(QLabel("Source:"))
        controls.addWidget(self.log_source)
        controls.addWidget(QLabel("Lines:"))
        controls.addWidget(self.log_lines)
        controls.addWidget(self.log_threats_only)
        controls.addWidget(btn_refresh)
        controls.addStretch()
        layout.addLayout(controls)

        self.logs_output = QPlainTextEdit()
        self.logs_output.setReadOnly(True)
        layout.addWidget(self.logs_output)

        return tab

    def _build_exclusions_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.excl_list = QListWidget()
        layout.addWidget(self.excl_list)

        btn_row = QHBoxLayout()
        btn_reload = QPushButton("Reload from Config")
        btn_reload.clicked.connect(self.load_exclusions)
        btn_add = QPushButton("Add Folder Exclusion...")
        btn_add.clicked.connect(self.add_exclusion)
        btn_remove = QPushButton("Remove Selected")
        btn_remove.clicked.connect(self.remove_selected_exclusion)
        btn_row.addWidget(btn_reload)
        btn_row.addWidget(btn_add)
        btn_row.addWidget(btn_remove)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        return tab

    def _build_tray(self):
        self.tray = QSystemTrayIcon(self)
        self.tray.setIcon(make_shield_icon("partial"))
        self.tray.setToolTip("Linux ClamAV EDR")

        menu = QMenu()
        act_open = QAction("Open Control Center", self)
        act_open.triggered.connect(self.show_and_raise)
        act_start = QAction("Start Protection", self)
        act_start.triggered.connect(self.action_start_all)
        act_stop = QAction("Stop Protection", self)
        act_stop.triggered.connect(self.action_stop_all)
        act_update = QAction("Update Signatures", self)
        act_update.triggered.connect(self.action_update_db)
        act_scan = QAction("Quick Scan Folder...", self)
        act_scan.triggered.connect(self.tray_quick_scan)
        act_quit = QAction("Quit Tray UI", self)
        act_quit.triggered.connect(QApplication.instance().quit)

        menu.addAction(act_open)
        menu.addSeparator()
        menu.addAction(act_start)
        menu.addAction(act_stop)
        menu.addAction(act_update)
        menu.addAction(act_scan)
        menu.addSeparator()
        menu.addAction(act_quit)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self.on_tray_activated)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()

    def on_tray_activated(self, reason):
        trigger = QSystemTrayIcon.ActivationReason.Trigger if QT_VERSION == 6 else QSystemTrayIcon.Trigger
        if reason == trigger:
            if self.isVisible():
                self.hide()
            else:
                self.show_and_raise()

    def show_and_raise(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event):
        if QSystemTrayIcon.isSystemTrayAvailable():
            event.ignore()
            self.hide()
            if not self.tray_notified_minimize:
                self.tray.showMessage(
                    "Linux ClamAV EDR",
                    "Running in the system tray. Right-click the shield icon to manage protection or quit.",
                )
                self.tray_notified_minimize = True
        else:
            event.accept()

    def refresh_status(self):
        rows = [
            ("Signature Updater (Freshclam)", self.env["FRESHCLAM_SERVICE"]),
            ("Main Scanner Engine (clamd)", self.env["CLAMD_SERVICE"]),
            ("On-Access Interceptor (fanotify)", self.env["CLAMONACC_SERVICE"]),
            ("Active Quarantine Watcher", self.env["WATCHER_SERVICE"]),
            ("7-Day Quarantine Cleanup", self.env["CLEANUP_TIMER"]),
        ]

        states = {}
        for idx, (label, unit) in enumerate(rows):
            state = get_unit_state(unit)
            states[unit] = state
            self.service_table.setItem(idx, 0, QTableWidgetItem(label))
            self.service_table.setItem(idx, 1, QTableWidgetItem(unit))
            status_item = QTableWidgetItem(state.upper())
            if state == "active":
                status_item.setForeground(QColor("#16a34a"))
            elif state == "failed":
                status_item.setForeground(QColor("#dc2626"))
            else:
                status_item.setForeground(QColor("#d97706"))
            self.service_table.setItem(idx, 2, status_item)

        core_units = [self.env["CLAMD_SERVICE"], self.env["CLAMONACC_SERVICE"], self.env["WATCHER_SERVICE"]]
        active_core = sum(1 for u in core_units if states.get(u) == "active")

        if active_core == len(core_units):
            prot_state = "protected"
            self.banner.setStyleSheet("QFrame { background-color: #14532d; color: #ffffff; border-radius: 6px; padding: 6px; }")
            self.banner_title.setText("PROTECTED — Real-Time On-Access Prevention Active")
            self.banner_sub.setText("Kernel fanotify blocking and active quarantine monitoring are running.")
        elif active_core > 0:
            prot_state = "partial"
            self.banner.setStyleSheet("QFrame { background-color: #78350f; color: #ffffff; border-radius: 6px; padding: 6px; }")
            self.banner_title.setText("PARTIAL — Some Protection Services Are Inactive")
            self.banner_sub.setText("Click 'Start Protection' to activate all ClamAV EDR layers.")
        else:
            prot_state = "stopped"
            self.banner.setStyleSheet("QFrame { background-color: #7f1d1d; color: #ffffff; border-radius: 6px; padding: 6px; }")
            self.banner_title.setText("UNPROTECTED — Real-Time ClamAV EDR Is Stopped")
            self.banner_sub.setText("Click 'Start Protection' to enable real-time malware blocking.")

        if prot_state != self.last_protection_state:
            icon = make_shield_icon(prot_state)
            self.setWindowIcon(icon)
            self.tray.setIcon(icon)
            self.last_protection_state = prot_state

        self.tray.setToolTip(f"Linux ClamAV EDR: {prot_state.upper()}")

    def _run_pkexec_task(self, cmd_args, output_widget: QPlainTextEdit, done_callback=None, status_msg="Running privileged action..."):
        if self.active_proc is not None:
            QMessageBox.information(self, "Busy", "Another privileged action is currently running.")
            return

        self.status_bar_label.setText(status_msg)
        if output_widget is not None:
            output_widget.clear()

        proc = QProcess(self)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels if QT_VERSION == 6 else QProcess.MergedChannels)
        proc.readyReadStandardOutput.connect(lambda: self._append_proc_output(proc, output_widget))
        proc.finished.connect(lambda code, _status: self._on_pkexec_finished(proc, code, done_callback))
        self.active_proc = proc
        proc.start("pkexec", cmd_args)

    def _append_proc_output(self, proc: QProcess, output_widget: QPlainTextEdit):
        data = bytes(proc.readAllStandardOutput()).decode("utf-8", errors="replace")
        if output_widget is not None and data:
            output_widget.moveCursor(output_widget.textCursor().MoveOperation.End if QT_VERSION == 6 else output_widget.textCursor().End)
            output_widget.insertPlainText(data)

    def _on_pkexec_finished(self, proc: QProcess, exit_code: int, done_callback):
        self.active_proc = None
        self.status_bar_label.setText(f"Completed (exit code {exit_code})")
        self.refresh_status()
        if done_callback:
            done_callback(exit_code)
        proc.deleteLater()

    def action_start_all(self):
        self._run_pkexec_task([resolve_cmd("clam-start")], self.dash_output, status_msg="Starting ClamAV EDR services...")

    def action_stop_all(self):
        self._run_pkexec_task([resolve_cmd("clam-stop")], self.dash_output, status_msg="Stopping ClamAV EDR services...")

    def action_restart_all(self):
        cmd = (
            f"systemctl stop {shlex.quote(self.env['CLAMONACC_SERVICE'])} {shlex.quote(self.env['WATCHER_SERVICE'])} 2>/dev/null || true; "
            f"systemctl restart {shlex.quote(self.env['CLAMD_SERVICE'])}; "
            f"for i in $(seq 1 60); do [ -S {shlex.quote(self.env['CLAMD_SOCK'] or '/run/clamd.scan/clamd.sock')} ] && break; sleep 1; done; "
            f"systemctl start {shlex.quote(self.env['WATCHER_SERVICE'])} {shlex.quote(self.env['CLAMONACC_SERVICE'])}"
        )
        self._run_pkexec_task(["/bin/bash", "-c", cmd], self.dash_output, status_msg="Restarting ClamAV EDR services...")

    def action_update_db(self):
        cmd = (
            f"systemctl stop {shlex.quote(self.env['FRESHCLAM_SERVICE'])} 2>/dev/null || true; "
            "freshclam; "
            f"systemctl start {shlex.quote(self.env['FRESHCLAM_SERVICE'])} 2>/dev/null || true; "
            f"systemctl reload {shlex.quote(self.env['CLAMD_SERVICE'])} 2>/dev/null || true"
        )
        self._run_pkexec_task(["/bin/bash", "-c", cmd], self.dash_output, status_msg="Updating ClamAV signature database...")

    def pick_scan_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select File to Scan", str(Path.home()))
        if path:
            self.scan_target_label.setText(path)

    def pick_scan_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Select Folder to Scan", str(Path.home()))
        if path:
            self.scan_target_label.setText(path)

    def tray_quick_scan(self):
        self.show_and_raise()
        self.tabs.setCurrentIndex(1)
        self.pick_scan_folder()
        self.run_manual_scan()

    def run_manual_scan(self):
        if self.scan_proc is not None:
            return
        target = self.scan_target_label.text().strip()
        if not target or not Path(target).exists():
            QMessageBox.warning(self, "Invalid Target", "Please select an existing file or folder.")
            return

        self.scan_output.clear()
        self.btn_run_scan.setEnabled(False)
        self.btn_cancel_scan.setEnabled(True)
        self.status_bar_label.setText(f"Scanning {target}...")

        proc = QProcess(self)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels if QT_VERSION == 6 else QProcess.MergedChannels)
        proc.readyReadStandardOutput.connect(lambda: self._append_proc_output(proc, self.scan_output))
        proc.finished.connect(lambda code, _st: self._on_scan_finished(proc, code))
        self.scan_proc = proc

        clamdscan = shutil.which("clamdscan")
        if clamdscan and self.env["CLAMD_CONF"] and get_unit_state(self.env["CLAMD_SERVICE"]) == "active":
            proc.start(clamdscan, ["--fdpass", "--multiscan", "-c", self.env["CLAMD_CONF"], target])
        else:
            clamscan = shutil.which("clamscan") or "clamscan"
            proc.start(clamscan, ["-r", "-i", target])

    def cancel_manual_scan(self):
        if self.scan_proc is not None:
            self.scan_proc.kill()

    def _on_scan_finished(self, proc: QProcess, exit_code: int):
        self.scan_proc = None
        self.btn_run_scan.setEnabled(True)
        self.btn_cancel_scan.setEnabled(False)
        if exit_code == 0:
            self.status_bar_label.setText("Scan complete: No threats found.")
        elif exit_code == 1:
            self.status_bar_label.setText("Scan complete: Threat(s) detected!")
            QMessageBox.warning(self, "Threat Detected", "ClamAV detected infected file(s). Check the scan output.")
        else:
            self.status_bar_label.setText(f"Scan finished (code {exit_code})")
        proc.deleteLater()

    def load_quarantine_list(self):
        if self.quarantine_proc is not None:
            return
        self.status_bar_label.setText("Loading quarantine list...")
        proc = QProcess(self)
        proc.finished.connect(lambda code, _st: self._on_quarantine_list_finished(proc, code))
        self.quarantine_proc = proc
        proc.start("pkexec", [resolve_cmd("clam-restore"), "--list"])

    def _on_quarantine_list_finished(self, proc: QProcess, exit_code: int):
        self.quarantine_proc = None
        out = bytes(proc.readAllStandardOutput()).decode("utf-8", errors="replace")
        err = bytes(proc.readAllStandardError()).decode("utf-8", errors="replace")
        proc.deleteLater()

        if exit_code != 0:
            self.status_bar_label.setText("Failed to load quarantine list.")
            if err.strip():
                QMessageBox.warning(self, "Error", err.strip())
            return

        rows = []
        for line in out.splitlines():
            if "\t" in line:
                parts = line.split("\t", 2)
                if len(parts) == 3:
                    rows.append(parts)

        self.quarantine_table.setRowCount(len(rows))
        for idx, (fname, size, mtime) in enumerate(rows):
            self.quarantine_table.setItem(idx, 0, QTableWidgetItem(fname))
            self.quarantine_table.setItem(idx, 1, QTableWidgetItem(size))
            self.quarantine_table.setItem(idx, 2, QTableWidgetItem(mtime))
        self.status_bar_label.setText(f"Loaded {len(rows)} quarantined item(s).")

    def _selected_quarantine_name(self) -> str:
        row = self.quarantine_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Selection Required", "Select a quarantined file first.")
            return ""
        item = self.quarantine_table.item(row, 0)
        return item.text() if item else ""

    def restore_selected_quarantine(self):
        name = self._selected_quarantine_name()
        if not name:
            return
        self._run_pkexec_task(
            [resolve_cmd("clam-restore"), "--restore", name],
            None,
            done_callback=lambda code: (self.load_quarantine_list(), QMessageBox.information(self, "Restore", f"Restored '{name}' to ~/clamav_restored.") if code == 0 else None),
            status_msg=f"Restoring {name}...",
        )

    def delete_selected_quarantine(self):
        name = self._selected_quarantine_name()
        if not name:
            return
        confirm = QMessageBox.question(
            self,
            "Delete Permanently",
            f"Permanently delete quarantined archive '{name}'? This cannot be undone.",
        )
        yes_btn = QMessageBox.StandardButton.Yes if QT_VERSION == 6 else QMessageBox.Yes
        if confirm != yes_btn:
            return
        self._run_pkexec_task(
            [resolve_cmd("clam-restore"), "--delete", name],
            None,
            done_callback=lambda _code: self.load_quarantine_list(),
            status_msg=f"Deleting {name}...",
        )

    def load_logs(self):
        src = self.log_source.currentText()
        lines = self.log_lines.currentText()
        cmd = ["journalctl", "-n", lines, "--no-pager"]
        if src == "All ClamAV EDR Units":
            for unit in (
                self.env["CLAMD_SERVICE"],
                self.env["CLAMONACC_SERVICE"],
                self.env["WATCHER_SERVICE"],
                self.env["FRESHCLAM_SERVICE"],
            ):
                cmd.extend(["-u", unit])
        else:
            cmd.extend(["-u", src])

        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        text = res.stdout
        if self.log_threats_only.isChecked():
            filtered = [ln for ln in text.splitlines() if "FOUND" in ln]
            text = "\n".join(filtered) if filtered else "(No FOUND threat entries in selected log range)"
        self.logs_output.setPlainText(text)

    def load_exclusions(self):
        self.excl_list.clear()
        conf = self.env["CLAMD_CONF"]
        if not conf or not Path(conf).is_file():
            return
        try:
            for line in Path(conf).read_text(errors="ignore").splitlines():
                m = re.match(r'^\s*OnAccessExcludePath\s+(.+)$', line)
                if m:
                    val = m.group(1).strip().strip('"')
                    self.excl_list.addItem(val)
        except OSError as exc:
            self.status_bar_label.setText(f"Could not read {conf}: {exc}")

    def add_exclusion(self):
        conf = self.env["CLAMD_CONF"]
        if not conf:
            QMessageBox.warning(self, "Error", "ClamAV configuration file was not found.")
            return
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Exclude", str(Path.home()))
        if not folder:
            return
        folder = os.path.realpath(folder).rstrip("/")
        existing = [self.excl_list.item(i).text() for i in range(self.excl_list.count())]
        if folder in existing:
            QMessageBox.information(self, "Already Excluded", f"{folder} is already excluded.")
            return

        escaped_re = re.escape(folder)
        line_onaccess = f'OnAccessExcludePath "{folder}"' if " " in folder else f"OnAccessExcludePath {folder}"
        line_regex = f"ExcludePath ^{escaped_re}(/|$)"
        cmd = (
            f"python3 -c {shlex.quote(self._py_add_excl_script(conf, line_onaccess, line_regex))} && "
            f"systemctl stop {shlex.quote(self.env['CLAMONACC_SERVICE'])} 2>/dev/null || true; "
            f"systemctl restart {shlex.quote(self.env['CLAMD_SERVICE'])} && "
            f"for i in $(seq 1 60); do [ -S {shlex.quote(self.env['CLAMD_SOCK'] or '/run/clamd.scan/clamd.sock')} ] && break; sleep 1; done && "
            f"systemctl start {shlex.quote(self.env['CLAMONACC_SERVICE'])}"
        )
        self._run_pkexec_task(["/bin/bash", "-c", cmd], None, done_callback=lambda _c: self.load_exclusions(), status_msg=f"Excluding {folder}...")

    def remove_selected_exclusion(self):
        item = self.excl_list.currentItem()
        if not item:
            QMessageBox.information(self, "Selection Required", "Select an exclusion path to remove.")
            return
        target = item.text()
        conf = self.env["CLAMD_CONF"]
        cmd = (
            f"python3 -c {shlex.quote(self._py_rem_excl_script(conf, target))} && "
            f"systemctl stop {shlex.quote(self.env['CLAMONACC_SERVICE'])} 2>/dev/null || true; "
            f"systemctl restart {shlex.quote(self.env['CLAMD_SERVICE'])} && "
            f"for i in $(seq 1 60); do [ -S {shlex.quote(self.env['CLAMD_SOCK'] or '/run/clamd.scan/clamd.sock')} ] && break; sleep 1; done && "
            f"systemctl start {shlex.quote(self.env['CLAMONACC_SERVICE'])}"
        )
        self._run_pkexec_task(["/bin/bash", "-c", cmd], None, done_callback=lambda _c: self.load_exclusions(), status_msg=f"Removing {target}...")

    @staticmethod
    def _py_add_excl_script(conf: str, line_onaccess: str, line_regex: str) -> str:
        return (
            "import pathlib; "
            f"p = pathlib.Path({conf!r}); "
            "txt = p.read_text(); "
            f"txt = txt.rstrip() + '\\n' + {line_regex!r} + '\\n' + {line_onaccess!r} + '\\n'; "
            "p.write_text(txt)"
        )

    @staticmethod
    def _py_rem_excl_script(conf: str, target: str) -> str:
        return (
            "import pathlib, re; "
            f"p = pathlib.Path({conf!r}); "
            f"t = {target!r}; "
            "lines = []; "
            "for ln in p.read_text().splitlines():\n"
            "  if ln.strip() in (f'OnAccessExcludePath {t}', f'OnAccessExcludePath \"{t}\"'): continue\n"
            "  if ln.strip() == f'ExcludePath ^{re.escape(t)}(/|$)': continue\n"
            "  lines.append(ln)\n"
            "p.write_text('\\n'.join(lines) + '\\n')"
        )


def main():
    parser = argparse.ArgumentParser(description="Linux ClamAV EDR Control Center & System Tray")
    parser.add_argument("--tray", action="store_true", help="Start minimized in the system tray")
    args = parser.parse_args()

    app = QApplication(sys.argv)
    app.setApplicationName("Linux ClamAV EDR")
    app.setQuitOnLastWindowClosed(False)
    _win = ClamAVEDRWindow(start_in_tray=args.tray)
    sys.exit(app.exec() if hasattr(app, "exec") else app.exec_())


if __name__ == "__main__":
    main()
