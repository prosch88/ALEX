#!/usr/bin/env python3
# ALEX - Android Logical Extractor (c) C.Peter 2025
# Licensed under GPLv3 License

import sys
import os
os.environ["PATH"] += os.pathsep + "/usr/local/bin"
sys.path.insert(0, os.path.dirname(__file__))
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")
if sys.__stdout__ is None:
    sys.__stdout__ = sys.stdout
if sys.__stderr__ is None:
    sys.__stderr__ = sys.stderr
from PIL import ImageTk, Image, ExifTags, ImageDraw, ImageFont
from datetime import datetime, timedelta, timezone, date
from importlib.metadata import version
from adbutils._utils import append_path
from io import BytesIO
from pathlib import Path, PurePosixPath
from pdfme import build_pdf
from alex.command_log import adb_call, log_process, set_logger
from alex.hashing import sha256_file
from alex import root_methods
from types import SimpleNamespace
import alex.fastboot as fastboot
import alex.scope_preview as scope_preview
import alex.ufed_style as ufed_style
import alex.devdump as devdump
import alex.apk_inventory as apk_inventory
import alex.wifi_adb as wifi_adb
import alex.samsung_sdb as samsung_sdb
import alex.exploits as exploits
import alex.dirty_shell as dirty_shell
import alex.shot_ut as shot_ut
import alex.ab_decrypt as ab_decrypt
from alex.wa_menu import WaMenu
import alex.case_uco as case_uco
import alex.acquisition_record as acquisition_record
import alex.ctk_pie_chart as ctk_pie_chart
import numpy as np
import uiautomator2 as u2
import ipaddress
import sqlite3
import shutil
import errno
import json
import queue
import zipfile
import tarfile
import hashlib
import imagehash
import tempfile
import threading
import adbutils
import subprocess
import platform
import socket
import select
import stat
import time
import typing
import pathlib
import re
import io
import unicodedata

if sys.platform == "darwin":

    extra_paths = [
        "/opt/local/bin",      # MacPorts
        "/opt/homebrew/bin",   # Homebrew ARM
        "/usr/local/bin",      # Homebrew Intel
    ]

    current_paths = os.environ.get("PATH", "").split(os.pathsep)

    os.environ["PATH"] = os.pathsep.join(
        [p for p in extra_paths if os.path.isdir(p)]
        + [p for p in current_paths if p not in extra_paths]
    )

if os.name == "posix" and platform.uname().system != "Darwin":
    dpi_file = pathlib.Path(__file__).parent / "assets" / "dpi96"
    os.environ["XENVIRONMENT"] = str(dpi_file)

import customtkinter as ctk
import tkinter as tk
import tkinter.ttk as ttk
from tkinter import StringVar

if os.name == "posix":
    from alex.linux_dpi import get_linux_scale_factor
    scaling = get_linux_scale_factor()
    if scaling == 1.5:
        scaling += 0.04
else:
    scaling = 1.0

ctk.set_appearance_mode("dark")  # Dark Mode
ctk.set_default_color_theme(os.path.join(os.path.dirname(__file__), "assets" , "alex_theme.json" ))
ctk.set_window_scaling(scaling)
ctk.set_widget_scaling(scaling)



class MyApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.stop_event = threading.Event()
        if getattr(sys, 'frozen', False):
            self.report_callback_exception = self.global_exception_handler
            threading.excepthook = lambda args: self.global_exception_handler(args.exc_type, args.exc_value, args.exc_traceback)
            sys.excepthook = lambda exc_type, exc_value, exc_traceback: self.global_exception_handler(exc_type, exc_value, exc_traceback)

        # Define Window
        self.title(f"Android Logical Extractor {a_version}")
        self.geometry(f"{resx}x{resy}")
        self.resizable(False, False)
        if platform.uname().system == "Darwin":
            self.iconpath = ImageTk.PhotoImage(file=os.path.join(os.path.dirname(__file__), "assets" , "alex.icns" ))
        else:
            self.iconpath = ImageTk.PhotoImage(file=os.path.join(os.path.dirname(__file__), "assets" , "alex.png" ))
        self.wm_iconbitmap()
        self.iconphoto(False, self.iconpath)

        # Create frames
        self.left_frame = ctk.CTkFrame(self, width=leftx, corner_radius=0, fg_color="#2E2E2E", bg_color="#2E2E2E")
        self.left_frame.grid(row=0, column=0, sticky="ns")

        self.right_frame = ctk.CTkFrame(self, width=rightx, fg_color="#212121")
        self.right_frame.grid(row=0, column=1, sticky="nsew")
        self.grid_columnconfigure(1, weight=1)

       # Font:

        ctk.FontManager.load_font(os.path.join(os.path.dirname(__file__), "assets" , "NotoSansMono-UFADE.ttf" ))
        ctk.FontManager.load_font(os.path.join(os.path.dirname(__file__), "assets" , "NotoSans-Medium.ttf" ))

        if platform.uname().system == 'Windows':
            self.stfont = ctk.CTkFont("Noto Sans Medium")
            self.monofont = ctk.CTkFont("Noto Sans Mono UFADE")
            self.monofont.configure(size=fsize)
        else:
            self.stfont = ctk.CTkFont("default")
        self.stfont.configure(size=fsize)

        self.font_current_size = self.stfont.actual("size")
        self.font_scaled_size = round(self.font_current_size * scaling)

        style = ttk.Style()
        style.theme_use("clam")

        # Create frames
        self.left_frame = ctk.CTkFrame(self, width=leftx, corner_radius=0, fg_color="#2E2E2E", bg_color="#2E2E2E")
        self.left_frame.grid(row=0, column=0, sticky="ns")

        self.right_frame = ctk.CTkFrame(self, width=rightx, fg_color="#212121")
        self.right_frame.grid(row=0, column=1, sticky="nsew")
        self.grid_columnconfigure(1, weight=1)

        # Widgets (left Frame))
        if platform.uname().system == 'Windows':
            self.info_text = ctk.CTkTextbox(self.left_frame, height=resy, width=leftx, fg_color="#2E2E2E", corner_radius=0, font=self.monofont, activate_scrollbars=False, wrap='none')

        elif platform.uname().system == 'Darwin':
            self.info_text = ctk.CTkTextbox(self.left_frame, height=resy, width=leftx, fg_color="#2E2E2E", corner_radius=0, font=("Menlo", fsize), activate_scrollbars=False, wrap='none')
        else:
            self.info_text = ctk.CTkTextbox(self.left_frame, height=resy, width=leftx, fg_color="#2E2E2E", corner_radius=0, font=("monospace", fsize), activate_scrollbars=False, wrap='none')
        if state != None:
            self.info_text.configure(text_color="#abb3bd")
        else:
            self.info_text.configure(text_color="#4d4d4d")
        self.info_text.insert("0.0", device_info)
        self.info_text.configure(state="disabled")
        self.info_text.pack(padx=10, pady=10)

        # Initialize menu
        self.menu_var = StringVar(value="MainMenu")

        # Placeholder for dynamic frame
        self.dynamic_frame = ctk.CTkFrame(self.right_frame, corner_radius=0, bg_color="#212121")
        self.dynamic_frame.pack(fill="both", expand=True, padx=0, pady=0)
        self.current_menu = None
        self.sdb_info = None
        self.dlog_stop = None

        # Show Main Menu
        ctk.CTkLabel(self.dynamic_frame, text="ALEX by Christian Peter", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="center")
        self.text = ctk.CTkLabel(self.dynamic_frame, width=400, height=250, font=self.stfont, text="Checking adb and device connection ...", anchor="w", justify="left")
        self.show_noadbserver()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        wa_menu = WaMenu(self, log, right_content)
        self.menu_registry = {
            "ReportMenu": self.show_report_menu,
            "AcqMenu": self.show_acquisition_menu,
            "LogMenu": self.show_log_menu,
            "AdvMenu": self.show_advanced_menu,
            "PDF": self.show_pdf_report,
            "DevInfo": self.show_save_device_info,
            "PullData": self.show_pull_data,
            "AdvUFED": self.show_ufed_bu,
            "PRFS": self.show_prfs,
            "ADBBU": self.show_adb_bu,
            "LogDump": self.show_logcat_dump,
            "LogLive": self.show_logcat_live,
            "Dumpsys": self.show_dumpsys_dump,
            "AppOps": self.show_app_ops,
            "Intrusion": self.show_intrusion,
            "ScreenDevice": self.screen_device,
            "ShotLoop": self.chat_shotloop,
            "FindAgent": self.show_find_agent,
            "PullAPKs": self.show_pull_apks,
            "BugReport": self.show_bugreport,
            "Content": self.show_content_dump,
            "CheckRoot": self.show_check_root,
            "RootAcq": self.show_root_acq_menu,
            "RootFFS": self.show_root_ffs,
            "TarRootFFS": self.show_root_tar_ffs,
            "Exploits": self.show_exploit_menu,
            "2020_0069": self.show_2020_0069,
            "2024_31317": self.show_2024_31317,
            "2024_0044": self.show_2024_0044,
            "2016_5195": self.show_2016_5195,
            "2016_10277": self.show_2016_10277,
            "2016_10277_undo": self.show_2016_10277_undo,
            "Physical": self.show_physical,
            "DataMenu": self.show_data_menu,
            "AbToPrfs": self.show_ab_to_prfs,
            "WaMenu": wa_menu.show_wa_menu,
            "WaFile": wa_menu.show_wa_file,
            "WaBatch": wa_menu.show_wa_batch,
        }


    def on_close(self):
        if self.dlog_stop is not None:
            self.dlog_stop.set()
            self.dlog_worker.join(timeout=2)
        if adb is not None and self.sdb_info is None:
            try:
                others = [entry for entry in adb_call(adb.list, extended=True) if entry.serial != snr_id]
                if not others:                                                                                          #other devices are attached: a second ALEX may be using the same adb server
                    adb_call(adb.server_kill)
            except Exception as e:
                print(e)
        self.destroy()
        os._exit(0)

    def show_main_menu(self):
         # Erase content of dynamic frame
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        global device
        if self.sdb_info is None:
            get_client(check=True)
            if device is None:
                self.after(20)
                self.show_noadbserver()
                return
        # Show Main Menu

        self.menu_var.set("MainMenu")
        self.current_menu = "MainMenu"
        self.skip = ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont)
        self.skip.grid(row=0, column=0, columnspan=2, sticky="w")
        if self.sdb_info is not None:
            self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Reporting Options", command=lambda: self.switch_menu("ReportMenu"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Acquisition Options", command=lambda: self.switch_menu("AcqMenu"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Logging Options", command=lambda: self.switch_menu("LogMenu"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Advanced Options", command=lambda: self.switch_menu("AdvMenu"), width=200, height=70, font=self.stfont),
            ]
        elif ut == True or aos == True:
            self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Reporting Options", command=lambda: self.switch_menu("ReportMenu"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Acquisition Options", command=lambda: self.switch_menu("AcqMenu"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Logging Options", command=lambda: self.switch_menu("LogMenu"), width=200, height=70, font=self.stfont, state="disabled"),
                ctk.CTkButton(self.dynamic_frame, text="Advanced Options", command=lambda: self.switch_menu("AdvMenu"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Exploit Options", command=lambda: self.switch_menu("Exploits"), width=200, height=70, font=self.stfont, state="disabled"),
            ]
        elif recovery == True:
            if rec_root == False:
                self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Reporting Options", command=lambda: self.switch_menu("ReportMenu"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Acquisition Options", command=lambda: self.switch_menu("AcqMenu"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Logging Options", command=lambda: self.switch_menu("LogMenu"), width=200, height=70, font=self.stfont, state="disabled"),
                ctk.CTkButton(self.dynamic_frame, text="Advanced Options", command=lambda: self.switch_menu("AdvMenu"), width=200, height=70, font=self.stfont, state="disabled"),
                ctk.CTkButton(self.dynamic_frame, text="Exploit Options", command=lambda: self.switch_menu("Exploits"), width=200, height=70, font=self.stfont, state="disabled"),
                ]
            else:
                self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Reporting Options", command=lambda: self.switch_menu("ReportMenu"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Acquisition Options", command=lambda: self.switch_menu("AcqMenu"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Logging Options", command=lambda: self.switch_menu("LogMenu"), width=200, height=70, font=self.stfont, state="disabled"),
                ctk.CTkButton(self.dynamic_frame, text="Advanced Options", command=lambda: self.switch_menu("AdvMenu"), width=200, height=70, font=self.stfont, state="disabled"),
                ctk.CTkButton(self.dynamic_frame, text="Exploit Options", command=lambda: self.switch_menu("Exploits"), width=200, height=70, font=self.stfont, state="disabled"),
                ]

        else:
            self.menu_buttons = [
            ctk.CTkButton(self.dynamic_frame, text="Reporting Options", command=lambda: self.switch_menu("ReportMenu"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Acquisition Options", command=lambda: self.switch_menu("AcqMenu"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Logging Options", command=lambda: self.switch_menu("LogMenu"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Advanced Options", command=lambda: self.switch_menu("AdvMenu"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Exploit Options", command=lambda: self.switch_menu("Exploits"), width=200, height=70, font=self.stfont),
            ]
        self.menu_text = ["Save information about the device and\ninstalled apps.",
                          "Allows logical, advanced logical and filesystem\nextractions.",
                          "Collect and dump device logs." if self.sdb_info is not None else "Collect the Bugreport, dumpsys and logcat logs",
                          "More specific options like screenshotting."]
        if self.sdb_info is None:
            self.menu_text.append("Access to implemented exploit methods,")
        self.menu_textbox = []
        for btn in self.menu_buttons:
            self.menu_textbox.append(ctk.CTkLabel(self.dynamic_frame, width=right_content, height=70, font=self.stfont, anchor="w", justify="left"))

        r=1
        i=0
        for btn in self.menu_buttons:
            btn.grid(row=r,column=0, padx=30, pady=10)
            self.menu_textbox[i].grid(row=r,column=1, padx=10, pady=10)
            self.menu_textbox[i].configure(text=self.menu_text[i])
            r+=1
            i+=1

    # Print out exception
    def global_exception_handler(self, type, value, tb):
        try:
            if self.text.winfo_ismapped():
                self.text.configure(text=f"Uh-Oh, An error was raised! Check the file:\nALEX_log_{snr}.log")
            else:
                self.text = ctk.CTkLabel(self.dynamic_frame, width=400, height=180, font=self.stfont, anchor="w", justify="left")
                self.text.configure(text=f"Error: {value}")
                self.text.pack(pady=50)
        except:
            self.text = ctk.CTkLabel(self.dynamic_frame, width=400, height=180, font=self.stfont, anchor="w", justify="left")
            self.text.configure(text=f"Error: {value}")
            self.text.pack(pady=50)
        log(f"Error: {value}")

    def switch_menu(self, menu_name, **kwargs):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        self.current_menu = menu_name
        menu = self.menu_registry.get(menu_name)
        if menu:
            menu(**kwargs)
        else:
            print(f"Unknown menu: {menu_name}")


    def show_detection_status(self, text):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        ctk.CTkLabel(self.dynamic_frame, text="ALEX by Christian Peter", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="center")
        self.text = ctk.CTkLabel(self.dynamic_frame, text=text, width=400, height=220, font=self.stfont, anchor="w", justify="left")
        self.text.pack(pady=50)

    # Function to check for adb-binary and device:
    def show_noadbserver(self):
        self.sdb_info = None
        self.show_detection_status("Device information is being retrieved. Please wait ...")
        start_error = False
        global device
        global adb
        global paired
        if device == None:
            itext = ("Please wait ...\n" +
                        "\n" + '{:13}'.format("Python: ") + "\t" + platform.python_version() +
                        "\n" + '{:13}'.format("adb: ") + "\t" + get_adb_version() +
                        "\n" + '{:13}'.format("adbutils: ") + "\t" + version('adbutils') +
                        "\n" + '{:13}'.format("fastboot: ") + "\t" + fb_found +
                        "\n" + '{:13}'.format("sdb: ") + "\t" + samsung_sdb.get_version() +
                        "\n\n" +
                        "   54 68 65 20 52 6f 61 64 20 67 6f \n" +
                        "   65 73 20 65 76 65 72 20 6f 6e 20 \n" +
                        "   61 6e 64 20 6f 6e 0a 44 6f 77 6e \n" +
                        "   20 66 72 6f 6d 20 74 68 65 20 64 \n" +
                        "   6f 6f 72 20 77 68 65 72 65 20 69 \n" +
                        "   74 20 62 65 67 61 6e 2e 0a 4e 6f \n" +
                        "   77 20 66 61 72 20 61 68 65 61 64 \n" +
                        "   20 74 68 65 20 52 6f 61 64 20 68 \n" +
                        "   61 73 20 67 6f 6e 65 2c 0a 41 6e \n" +
                        "   64 20 49 20 6d 75 73 74 20 66 6f \n" +
                        "   6c 6c 6f 77 2c 20 69 66 20 49 20 \n" +
                        "   63 61 6e 2e")
            self.info_text.configure(state="normal")
            self.info_text.delete("0.0", "end")
            self.info_text.configure(text_color="#4d4d4d")
            self.info_text.insert("0.0", itext)
            self.info_text.configure(state="disabled")
        self.text.update()

        adb_choices = list_adb_devices()
        try:
            sdb_choices = samsung_sdb.list_devices()
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            sdb_choices = []
        if fixed_serial is None and selected_serial is None:
            if len(adb_choices) + len(sdb_choices) > 1:
                self.show_device_choice(adb_choices, sdb_choices)
                return
            if not adb_choices and sdb_choices:
                self.choose_sdb_device(sdb_choices[0])
                return

        try:
            get_client()
        except Exception as e:
            start_error = True
            print(e)

        if start_error == True:
            self.text.configure(text="An error occured!\n\n" +
                            "Make sure the device is connected and the\ndeveloper options are enabled.")
            self.text.pack(pady=50)
            ctk.CTkButton(self.dynamic_frame, text="Check again", command=self.show_noadbserver).pack(pady=10)
            ctk.CTkButton(self.dynamic_frame, text="WiFi Pairing", command=self.show_wifi_pairing).pack(pady=10)
            ctk.CTkButton(self.dynamic_frame, text="Data Operations", fg_color="#2E2E2E", text_color="#DCE4EE", command=lambda: self.show_cwd(data=True)).pack(pady=10)
            itext = device_info or self.info_text.get("1.0", "end-1c")
            self.info_text.configure(state="normal")
            self.info_text.delete("0.0", "end")
            self.info_text.configure(text_color="#4d4d4d")
            self.info_text.insert("0.0", itext)
            self.info_text.configure(state="disabled")

        else:
            if adb == None:
                self.text.configure(text="No ADB Server found!\n\n" +
                                "Make sure ADB is installed (e.g. via Platform Tools)\nand available in PATH.")
                self.text.pack(pady=50)
                ctk.CTkButton(self.dynamic_frame, text="Check again", command=self.show_noadbserver).pack(pady=10)
                ctk.CTkButton(self.dynamic_frame, text="WiFi Pairing", command=self.show_wifi_pairing).pack(pady=10)
                ctk.CTkButton(self.dynamic_frame, text="Data Operations", fg_color="#2E2E2E", text_color="#DCE4EE", command=lambda: self.show_cwd(data=True)).pack(pady=10)
                itext = device_info
                self.info_text.configure(state="normal")
                self.info_text.delete("0.0", "end")
                self.info_text.configure(text_color="#4d4d4d")
                self.info_text.insert("0.0", itext)
                self.info_text.configure(state="disabled")
            elif adb != None and device == None:
                self.text.configure(text="No device found!\n\n" +
                                "Make sure the device is connected and the\ndeveloper options are enabled.")
                self.text.pack(pady=50)
                ctk.CTkButton(self.dynamic_frame, text="Check again", command=self.show_noadbserver).pack(pady=10)
                ctk.CTkButton(self.dynamic_frame, text="WiFi Pairing", command=self.show_wifi_pairing).pack(pady=10)
                ctk.CTkButton(self.dynamic_frame, text="Data Operations", fg_color="#2E2E2E", text_color="#DCE4EE", command=lambda: self.show_cwd(data=True)).pack(pady=10)
                itext = device_info
                self.info_text.configure(state="normal")
                self.info_text.delete("0.0", "end")
                self.info_text.configure(text_color="#4d4d4d")
                self.info_text.insert("0.0", itext)
                self.info_text.configure(state="disabled")
            elif device != None and paired == False:
                self.text.configure(text="Device is not authorized!\n\n" +
                                "Confirm the \"Always trust this Computer\" message\nand check again.")
                self.text.pack(pady=50)
                self.show_connection_buttons(self.show_noadbserver)
                itext = device_info
                self.info_text.configure(state="normal")
                self.info_text.delete("0.0", "end")
                self.info_text.configure(text_color="#abb3bd")
                self.info_text.insert("0.0", itext)
                self.info_text.configure(state="disabled")
            elif paired == True:
                itext = device_info
                self.info_text.configure(state="normal")
                self.info_text.delete("0.0", "end")
                self.info_text.configure(text_color="#abb3bd")
                self.info_text.insert("0.0", itext)
                self.info_text.configure(state="disabled")
                self.show_cwd()

            else:
                self.text.configure(text="Unknown operation state.")
                self.text.pack(pady=50)
                itext = device_info
                self.info_text.configure(state="normal")
                self.info_text.delete("0.0", "end")
                self.info_text.configure(text_color="#abb3bd")
                self.info_text.insert("0.0", itext)
                self.info_text.configure(state="disabled")
                self.text.configure(text="ADB Server found!")
                self.text.pack(pady=50)
                pass

    #More than one device is attached: the examiner chooses the device to work with
    def show_device_choice(self, choices, sdb_choices):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        ctk.CTkLabel(self.dynamic_frame, text="ALEX by Christian Peter", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="center")
        self.text = ctk.CTkLabel(self.dynamic_frame, width=430, height=60, font=self.stfont, anchor="w", justify="left",
                                 text="More than one device is connected.\nChoose the device to work with:")
        self.text.pack(pady=(40, 15))
        rows = [(entry, entry.tags.get("model", ""), "ADB") for entry in choices]
        rows.extend((entry, entry.model, "SDB") for entry in sdb_choices)
        serial_width = max([196] + [self.stfont.measure(entry.serial) + 32 for entry, _, _ in rows])
        model_width = max([150] + [self.stfont.measure(model) + 40 for _, model, _ in rows])
        status_width = max([134] + [
            self.stfont.measure(f"{transport}, {entry.state}") + 16 for entry, _, transport in rows
        ])
        if len(rows) > 8:
            device_frame = ctk.CTkScrollableFrame(self.dynamic_frame, width=max(500, serial_width + model_width + status_width), height=280)
        else:
            device_frame = ctk.CTkFrame(self.dynamic_frame)
        device_frame.pack()
        device_frame.grid_columnconfigure(0, minsize=serial_width)
        device_frame.grid_columnconfigure(1, minsize=model_width, weight=1)
        device_frame.grid_columnconfigure(2, minsize=status_width)

        for row, (entry, model, transport) in enumerate(rows):
            if transport == "ADB":
                select = lambda serial=entry.serial: self.choose_device(serial)
            else:
                select = lambda entry=entry: self.choose_sdb_device(entry)
            ctk.CTkButton(device_frame, text=entry.serial, width=180, font=self.stfont, command=select).grid(row=row, column=0, padx=8, pady=4, sticky="ew")
            ctk.CTkLabel(device_frame, text=model, width=0, font=self.stfont, anchor="w", justify="left").grid(row=row, column=1, padx=20, sticky="ew")
            ctk.CTkLabel(device_frame, text=f"{transport}, {entry.state}", text_color="#4d4d4d", width=0, font=self.stfont, anchor="w", justify="left").grid(row=row, column=2, padx=8, sticky="ew")
        ctk.CTkButton(self.dynamic_frame, text="Check again", fg_color="#2E2E2E", text_color="#DCE4EE", command=self.show_noadbserver).pack(pady=20)

    def choose_device(self, serial):
        global selected_serial
        selected_serial = serial
        self.show_noadbserver()

    def choose_sdb_device(self, entry):
        global snr
        global b_mac
        if entry.state != "device":
            self.show_sdb_authorization(entry.serial, entry)
            return
        self.show_sdb_check_progress()
        info, snr, fields = samsung_sdb.get_device_info(entry)
        b_mac = fields["BT-MAC"]
        self.sdb_info = (entry, fields)
        self.info_text.configure(state="normal", text_color="#abb3bd")
        self.info_text.delete("0.0", "end")
        self.info_text.insert("0.0", info)
        self.info_text.configure(state="disabled")
        self.show_cwd()

    def show_connection_buttons(self, check_again):
        ctk.CTkButton(self.dynamic_frame, text="Check again", command=check_again).pack(pady=10)
        ctk.CTkButton(self.dynamic_frame, text="WiFi Pairing", command=self.show_wifi_pairing).pack(pady=10)
        ctk.CTkButton(self.dynamic_frame, text="Data Operations", fg_color="#2E2E2E", text_color="#DCE4EE", command=lambda: self.show_cwd(data=True)).pack(pady=10)

    def show_sdb_authorization(self, serial, entry=None, error=None):
        status = "Device is not authorized!" if entry else "No device found!"
        details = error or "Confirm the connection request on the device\nand check again."
        self.show_detection_status(f"{status}\n\n{details}")
        self.text.configure(wraplength=400)
        self.info_text.configure(state="normal", text_color="#abb3bd" if entry else "#4d4d4d")
        self.info_text.delete("0.0", "end")
        info = unauthorized_device_info("Address:", serial) if entry else f"No device detected!\n\n{'Address:':13}\t{serial}"
        self.info_text.insert("0.0", info)
        self.info_text.configure(state="disabled")
        self.show_connection_buttons(lambda: self.check_sdb_device(serial))

    def show_sdb_check_progress(self):
        self.show_detection_status("Device information is being retrieved. Please wait ...")
        self.text.update_idletasks()

    def check_sdb_device(self, serial, error=None):
        self.show_sdb_check_progress()
        try:
            entry = samsung_sdb.find_device(serial)
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            self.show_sdb_authorization(serial, error=str(exc))
            return
        if entry is not None and entry.state == "device":
            self.choose_sdb_device(entry)
        else:
            self.show_sdb_authorization(serial, entry, error)

    #Show the Wifi-Pairing
    def show_wifi_pairing(self):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        ctk.CTkLabel(self.dynamic_frame, text="ALEX by Christian Peter", text_color="#3f3f3f", height=40, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Wireless Debugging", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="\nChoose the Pairing method:", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.change = ctk.IntVar(self, 0)
        self.choose = ctk.StringVar(self, "Abort")
        self.qrb = ctk.CTkButton(self.dynamic_frame, text="QR-Code", font=self.stfont, command=lambda: self.choose.set("qr"))
        self.qrb.pack(pady=5)
        self.pinb = ctk.CTkButton(self.dynamic_frame, text="Pairing Code", font=self.stfont, command=lambda: self.choose.set("pin"))
        self.pinb.pack(pady=5)
        sdb_button = ctk.CTkButton(self.dynamic_frame, text="Samsung SDB", font=self.stfont, command=lambda: self.choose.set("sdb"))
        sdb_button.pack(pady=5)
        self.backb = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=lambda: self.choose.set("Abort"))
        self.backb.pack(pady=5)
        self.wait_variable(self.choose)
        if self.choose.get() == "sdb":
            self.show_samsung_sdb()
            return
        if self.choose.get() == "Abort":
            self.show_noadbserver()
            return
        self.qrb.pack_forget()
        self.pinb.pack_forget()
        sdb_button.pack_forget()
        self.backb.pack_forget()
        if self.choose.get() == "qr":
            self.text.configure(text="Please activate Wireless Debugging and scan the shown QR Code.", anchor="n", height=20)
            self.placeholder_image = ctk.CTkImage(dark_image=Image.open(os.path.join(os.path.dirname(__file__), "assets" , "qr_ph.png")), size=(256, 256))
            self.imglabel = ctk.CTkLabel(self.dynamic_frame, image=self.placeholder_image, text=" ", width=256, height=256, font=self.stfont,  justify="left")
            self.imglabel.pack()
            self.backb = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=self.show_noadbserver)
            self.backb.pack(pady=30)
            self.pair_wifi = threading.Thread(target=lambda: wifi_adb.wifi_pair(self.change, self.imglabel))
            self.pair_wifi.start()
        elif self.choose.get() == "pin":
            self.text.configure(text="Enter the IP-Address, Port and Pairing-Code\nshown on the device Screen.", anchor="n", height=40)
            self.ipbox = ctk.CTkEntry(self.dynamic_frame, width=180, height=20, corner_radius=0, placeholder_text="IP Address")
            self.portbox = ctk.CTkEntry(self.dynamic_frame, width=180, height=20, corner_radius=0, placeholder_text="Port")
            self.pairbox = ctk.CTkEntry(self.dynamic_frame, width=180, height=20, corner_radius=0, placeholder_text="Pairing Code")
            self.ipbox.pack(pady=(10,5))
            self.portbox.pack(pady=5)
            self.pairbox.pack(pady=5)
            self.okbutton = ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.choose.set("ok"))
            self.okbutton.pack(pady=(30,10))
            self.backb = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=lambda: self.choose.set("Abort"))
            self.backb.pack(pady=5)
            while True:
                self.wait_variable(self.choose)
                if self.choose.get() == "Abort":
                    self.show_noadbserver()
                    return
                p_ip = self.ipbox.get().strip()
                p_port = self.portbox.get().strip()
                p_pair = self.pairbox.get().strip()
                try:
                    ipaddress.ip_address(p_ip)
                except ValueError:
                    self.text.configure(text="Invalid input! Provide a valid IP address.")
                    self.ipbox.focus_set()
                    continue
                if not re.fullmatch(r"[0-9]{1,5}", p_port) or not 1 <= int(p_port) <= 65535:
                    self.text.configure(text="Invalid input! Provide a port between 1 and 65535.")
                    self.portbox.focus_set()
                    continue
                if not re.fullmatch(r"[0-9]+", p_pair):
                    self.text.configure(text="Invalid input! The pairing code must contain only digits.")
                    self.pairbox.focus_set()
                    continue
                break

            self.okbutton.pack_forget()
            self.ipbox.pack_forget()
            self.portbox.pack_forget()
            self.pairbox.pack_forget()
            self.backb.pack_forget()
            self.text.configure(text="\n\n\nTrying to establish a connection with the device ...")
            self.pair_wifi = threading.Thread(target=lambda: wifi_adb.wifi_pair(self.change, p_addr=p_ip, p_port = p_port, p_pass=p_pair))
            self.pair_wifi.start()

        self.wait_variable(self.change)

        self.after(500, self.show_noadbserver())


    def show_samsung_sdb(self):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        ctk.CTkLabel(self.dynamic_frame, text="ALEX by Christian Peter", text_color="#3f3f3f", height=40, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Samsung  Tizen SDB", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        prompt = "Enter the IP-Address and Port (default 26101)\nof the Samsung Tizen device."
        status = ctk.CTkLabel(self.dynamic_frame, text=prompt, anchor="n", justify="left", width=585, height=40, font=self.stfont, wraplength=540)
        status.pack(pady=25)
        ipbox = ctk.CTkEntry(self.dynamic_frame, width=180, height=20, corner_radius=0, placeholder_text="IP Address")
        portbox = ctk.CTkEntry(self.dynamic_frame, width=180, height=20, corner_radius=0, placeholder_text="Port")
        ipbox.pack(pady=(20,5))
        portbox.insert(0, str(samsung_sdb.DEFAULT_PORT))
        portbox.pack(pady=5)

        def connect():
            try:
                address = ipaddress.ip_address(ipbox.get().strip())
                port = int(portbox.get().strip())
                if not 1 <= port <= 65535:
                    raise ValueError
            except ValueError:
                status.configure(text="Provide a valid IP address and a port between 1 and 65535.")
                return
            status.configure(text="Waiting for connection. Confirm the request on the Samsung Tizen device.")
            status.update_idletasks()
            serial = samsung_sdb.connection_address(address, port)
            error = None
            try:
                samsung_sdb.connect_device(serial)
            except FileNotFoundError:
                status.configure(text="SDB was not found. Make sure sdb is installed and available in PATH.")
                return
            except (OSError, RuntimeError) as exc:
                error = str(exc)
            except subprocess.TimeoutExpired:
                pass
            self.check_sdb_device(serial, error)

        okbutton = ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=connect)
        okbutton.pack(pady=(30,10))
        ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=self.show_wifi_pairing).pack(pady=5)


    # Select the working directory
    def show_cwd(self, data=False):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        global dir
        if getattr(sys, 'frozen', False):
            dir = os.path.join(os.path.expanduser('~'), "ALEX_out")
        else:
            dir = os.getcwd()
        ctk.CTkLabel(self.dynamic_frame, text="ALEX by Christian Peter", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="center")
        ctk.CTkLabel(self.dynamic_frame, text="Choose Output Directory:", height=30, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.browsebutton = ctk.CTkButton(self.dynamic_frame, text="Browse", text_color="#DCE4EE", font=self.stfont, command=lambda: self.browse_cwd(self.outputbox), width=60, fg_color="#2d2d35")
        self.browsebutton.pack(side="bottom", pady=(0,b_button_offset_y), padx=(0,b_button_offset_x))
        self.outputbox = ctk.CTkEntry(self.dynamic_frame, width=360, height=20, corner_radius=0, font=self.stfont, placeholder_text=[dir])
        self.outputbox.bind(sequence="<Return>", command=lambda x: self.choose_cwd(self.outputbox, data))
        self.outputbox.insert(0, string=dir)
        self.outputbox.pack(side="left", pady=(110,0), padx=(130,0))
        self.okbutton = ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.choose_cwd(self.outputbox, data))
        self.okbutton.pack(side="left", pady=(110,0), padx=(10,120))

    # Function to choose the working directoy
    def choose_cwd(self, outputbox, data=False):
        global dir
        global dir_top
        global cwd_selected
        user_input = outputbox.get()
        try:
            if user_input == '':
                user_input = '.'
            os.chdir(user_input)
            dir = os.getcwd()
            pass
        except:
            os.mkdir(user_input)
            os.chdir(user_input)
            dir = os.getcwd()
        if len(dir) > 48:
            dir_top = f"{dir[:45]}..."
        else:
            dir_top = dir
        cwd_selected = True
        set_logger(log)
        if data == False:
            self.show_main_menu()
        else:
            self.show_data_menu()

    # Filebrowser for working direcory
    def browse_cwd(self, outputbox):
        global dir
        olddir = dir
        self.okbutton.configure(state="disabled")
        outputbox.configure(state="disabled")
        if platform.uname().system == 'Linux':
            try:
                import crossfiledialog
                dir = crossfiledialog.choose_folder()
                if dir == "":
                    dir = olddir
            except:
                dir = ctk.filedialog.askdirectory()
                if not dir:
                    dir = olddir
        else:
            dir = ctk.filedialog.askdirectory()
            if not dir:
                dir = olddir
        self.okbutton.configure(state="enabled")
        outputbox.configure(state="normal")
        outputbox.delete(0, "end")
        outputbox.insert(0, string=dir)

    # Data Options Menu
    def show_data_menu(self):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        global snr
        snr = "data_operations"
        self.skip = ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont)
        self.skip.grid(row=0, column=0, columnspan=2, sticky="w")
        self.menu_buttons = [
            ctk.CTkButton(self.dynamic_frame, text="Reconstruct PRFS\nfrom AB", command=lambda: self.switch_menu("AbToPrfs"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="WhatsApp\nDecryption", command=lambda: self.switch_menu("WaMenu"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Switch to\nLive Operations", fg_color="#2E2E2E", text_color="#DCE4EE", command=self.show_noadbserver, width=200, height=70, font=self.stfont),
        ]
        self.menu_text = [
            "Decrypt an Android Backup (.ab) and restore\na PRFS-style filesystem into a ZIP.",
            "Decrypt WhatsApp .crypt15 databases using the\n64-hex end-to-end backup key.",
            "Restart ALEX to work with a Device.",
        ]
        self.menu_textbox = []
        for btn in self.menu_buttons:
            self.menu_textbox.append(ctk.CTkLabel(self.dynamic_frame, width=right_content, height=70, font=self.stfont, anchor="w", justify="left"))
        r = 1
        i = 0
        for btn in self.menu_buttons:
            btn.grid(row=r, column=0, padx=30, pady=10)
            self.menu_textbox[i].grid(row=r, column=1, padx=10, pady=10)
            self.menu_textbox[i].configure(text=self.menu_text[i])
            r += 1
            i += 1

    def show_ab_to_prfs(self):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        self.ab_file = None
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Reconstruct PRFS from AB", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Choose an Android Backup (.ab) file and provide\nthe Backup Password (if encrypted):", width=585, height=40, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.backup_text = ctk.CTkLabel(self.dynamic_frame, text="Chosen Backup:    < no backup chosen >", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.backup_text.pack(anchor="center", pady=5)
        self.browsebutton = ctk.CTkButton(self.dynamic_frame, text="Browse", font=self.stfont, command=lambda: self.choose_ab_file())
        self.browsebutton.pack(anchor="w", padx=80, pady=15)
        self.pw_text = ctk.CTkLabel(self.dynamic_frame, text="Enter the Backup Password: ", width=585, height=15, font=self.stfont, anchor="w", justify="left")
        self.pw_text.pack(anchor="center", pady=15)
        self.passwordbox = ctk.CTkEntry(self.dynamic_frame, width=200, height=20, corner_radius=0, show="*")
        self.passwordbox.bind(sequence="<Return>", command=lambda x: self.perf_ab_to_prfs())
        self.passwordbox.pack(anchor="w", padx=80, pady=5)
        self.passwordbox.configure(state="disabled")
        self.okbutton = ctk.CTkButton(self.dynamic_frame, text="Unback", font=self.stfont, command=lambda: self.perf_ab_to_prfs())
        self.okbutton.pack(anchor="w", padx=80, pady=15)
        self.okbutton.configure(state="disabled")
        self.backbutton = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, command=lambda: self.switch_menu("DataMenu"))
        self.backbutton.pack(anchor="e", pady=10, padx=(0,65))

    def choose_ab_file(self):
        self.browsebutton.configure(state="disabled")
        if platform.uname().system == 'Linux':
            try:
                import crossfiledialog
                ab_path = crossfiledialog.open_file(filter="*.ab")
            except:
                ab_path = ctk.filedialog.askopenfilename(filetypes=[("Android Backup", "*.ab")])
        else:
            ab_path = ctk.filedialog.askopenfilename(filetypes=[("Android Backup", "*.ab")])
        if not ab_path:
            self.backup_text.configure(text="Chosen Backup:    < no backup chosen >")
            self.ab_file = None
            self.passwordbox.configure(state="disabled")
            self.okbutton.configure(state="disabled")
            self.browsebutton.configure(state="enabled")
            return
        self.ab_file = ab_path
        self.backup_text.configure(text=f"Chosen Backup:    {os.path.basename(ab_path)}")
        self.passwordbox.configure(state="normal")
        self.okbutton.configure(state="enabled")
        self.browsebutton.configure(state="enabled")

    def perf_ab_to_prfs(self):
        try:
            self._perf_ab_to_prfs_impl()
        except Exception as e:
            log(f"perf_ab_to_prfs crashed: {e}")
            try:
                self.text.configure(text=f"An error occurred.\n{e}", height=60)
            except Exception:
                pass
            try:
                self.after(
                    100,
                    lambda: ctk.CTkButton(
                        self.dynamic_frame,
                        text="OK",
                        font=self.stfont,
                        command=lambda: self.switch_menu("DataMenu"),
                    ).pack(pady=40),
                )
            except Exception:
                pass

    def _perf_ab_to_prfs_impl(self):
        ab_path = self.ab_file
        if not ab_path or not os.path.isfile(ab_path):
            self.text.configure(text="No valid Android Backup file selected.", height=60)
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("DataMenu")).pack(pady=40))
            return

        # Capture before widgets are removed; empty means "no password entered"
        entered = (self.passwordbox.get() or "").strip()

        self.text.configure(text="Checking Backup. This might take a while.", height=60)
        self.backup_text.pack_forget()
        self.okbutton.pack_forget()
        self.passwordbox.pack_forget()
        self.pw_text.pack_forget()
        self.browsebutton.pack_forget()
        self.backbutton.pack_forget()

        self.change = ctk.IntVar(self, 0)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text=" ", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
        self.progress.pack()
        self.progress.start()

        # Same approach as live PRFS: probe with no password first (unencrypted .ab)
        self.check_header = threading.Thread(target=lambda: check_bu_pass(ab_path, self.change, None))
        self.check_header.start()
        self.wait_variable(self.change)

        if self.change.get() == 3:
            self.progress.pack_forget()
            self.prog_text.pack_forget()
            self.text.configure(text="The selected file is not a valid Android Backup.", height=60)
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("DataMenu")).pack(pady=40))
            return

        if self.change.get() == 1:
            bu_pass = None
        else:
            # Encrypted backup — require and verify the entered password
            if not entered:
                self.progress.pack_forget()
                self.prog_text.pack_forget()
                self.text.configure(text="This backup is encrypted.\nEnter the Backup Password and try again.", height=60)
                self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AbToPrfs")).pack(pady=40))
                return
            bu_pass = entered
            self.change.set(0)
            self.check_header = threading.Thread(target=lambda: check_bu_pass(ab_path, self.change, bu_pass))
            self.check_header.start()
            self.wait_variable(self.change)
            if self.change.get() != 1:
                self.progress.pack_forget()
                self.prog_text.pack_forget()
                self.text.configure(text="Wrong password.\nEnter the correct Backup Password and try again.", height=60)
                self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AbToPrfs")).pack(pady=40))
                return

        stem = Path(ab_path).stem
        zip_path = f'{stem}_prfs_{str(datetime.now().strftime("%Y_%m_%d_%H_%M_%S"))}.zip'
        log(f"Started offline AB to PRFS: {ab_path} -> {zip_path}")
        self.text.configure(text="Decrypting Android Backup into PRFS ZIP.")
        self.prog_text.configure(text="")
        self.change.set(0)
        zip = zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED, compresslevel=1)
        try:
            self.decrypt_backup = threading.Thread(target=lambda: ab_decrypt.backup_to_zip(ab_path, zip, bu_pass, self.change, self.prog_text, log=log))
            self.decrypt_backup.start()
            self.wait_variable(self.change)
        finally:
            zip.close()
        ab_complete = self.change.get() == 1

        self.change.set(0)
        self.text.configure(text="Calculating Zip-Hash. This may take a while.")
        self.prog_text.configure(text=" ")
        self.zip_hash = threading.Thread(target=lambda: do_hash_file(self.change, zip_path))
        self.zip_hash.start()
        self.wait_variable(self.change)
        global f_hash
        log(f"Created PRFS ZIP: {zip_path} SHA256={f_hash}")
        self.progress.pack_forget()
        self.prog_text.pack_forget()
        hash_line = f"\nSHA256: {f_hash}" if f_hash else ""
        if ab_complete:
            self.text.configure(text=f"PRFS reconstruction complete.\n{zip_path}{hash_line}", height=80)
        else:
            self.text.configure(text=f"The backup could not be read to its end. The ZIP is incomplete, see the log.\n{zip_path}{hash_line}", height=80)
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("DataMenu")).pack(pady=40))

    def show_save_device_info(self):
        filename = f"device_{snr}.txt"
        if self.sdb_info is None:
            save_info()
            text = f"Device info saved to: \n{filename}"
        else:
            text = "Retrieving installed applications. Please wait ..."
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        self.text = ctk.CTkLabel(self.dynamic_frame, width=420, height=200, font=self.stfont, text=text, anchor="w", justify="left", wraplength=500)
        self.text.pack(pady=50)
        if self.sdb_info is None:
            ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=self.show_main_menu).pack(pady=10)
            return

        status = self.text
        sdb_info = self.sdb_info
        report_path = pathlib.Path.cwd() / filename
        result = queue.Queue()

        def save_report():
            try:
                report = samsung_sdb.build_device_report(*sdb_info)
                report_path.write_text(report, encoding="utf-8")
            except Exception as error:
                result.put(error)
            else:
                result.put(None)

        def show_result():
            if not status.winfo_exists():
                return
            try:
                error = result.get_nowait()
            except queue.Empty:
                self.after(100, show_result)
                return
            if error is None:
                log("Saved Device Info")
                status.configure(text=f"Device info saved to: \n{filename}")
            else:
                status.configure(text=f"Could not save device info.\n{error}")
            ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=self.show_main_menu).pack(pady=10)

        threading.Thread(target=save_report, daemon=True).start()
        self.after(100, show_result)

    #Report Menu
    def show_report_menu(self):
        self.skip = ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont)
        self.skip.grid(row=0, column=0, columnspan=2, sticky="w")
        self.menu_buttons = [
            ctk.CTkButton(self.dynamic_frame, text="Save device info", command=lambda: self.switch_menu("DevInfo"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Create PDF Report", command=lambda: self.switch_menu("PDF"), width=200, height=70, font=self.stfont),
        ]
        self.menu_text = ["Save information about the device and\ninstalled apps. (as .txt)",
                          "Create a printable PDF device report"]
        self.menu_textbox = []
        for btn in self.menu_buttons:
            self.menu_textbox.append(ctk.CTkLabel(self.dynamic_frame, width=right_content, height=70, font=self.stfont, anchor="w", justify="left"))
        r=1
        i=0
        for btn in self.menu_buttons:
            btn.grid(row=r,column=0, padx=30, pady=10)
            self.menu_textbox[i].grid(row=r,column=1, padx=10, pady=10)
            self.menu_textbox[i].configure(text=self.menu_text[i])
            r+=1
            i+=1

        ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, command=self.show_main_menu).grid(row=r, column=1, padx=10, pady=10, sticky="e" )

    #Acquisition Menu
    def show_acquisition_menu(self):
        self.skip = ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont)
        self.skip.grid(row=0, column=0, columnspan=2, sticky="w")
        if self.sdb_info is not None:
            self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Pull Home Folder", command=self.show_pull_data, width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Partial Filesystem", command=lambda: self.show_pull_data(partial=True), width=200, height=70, font=self.stfont),
            ]
            self.menu_text = ["Pull the home directory", "Pull user-readable files from the device."]
        elif ut == True or aos == True:
            self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Pull \"Home\"", command=lambda: self.switch_menu("PullData"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Physical Acquisition", command=lambda: self.switch_menu("Physical"), width=200, height=70, font=self.stfont),
            ]
            self.menu_text = ["Extract the content of \"Home\" as a folder.",
                            "Extract a physical image of the Block-device.\n(Requires the sudo password)"]

        elif recovery == True:
            self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Physical Acquisition", command=lambda: self.switch_menu("Physical"), width=200, height=70, font=self.stfont),
            ]
            self.menu_text = ["Extract a physical image of the Block-device.\n(Block-device might be encrypted.)"]


        else:
            self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Pull \"sdcard\"", command=lambda: self.switch_menu("PullData"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="ADB Backup", command=lambda: self.switch_menu("ADBBU"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Logical+ Backup\n(UFED-Style)", command=lambda: self.switch_menu("AdvUFED"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Partially Restored\nFilesystem Backup", command=lambda: self.switch_menu("PRFS"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Filesystem / Physical\nBackups", command=lambda: self.switch_menu("CheckRoot"), width=200, height=70, font=self.stfont),
            ]
            self.menu_text = ["Extract the content of \"sdcard\" as a folder.",
                            "Perform an ADB-Backup.",
                            "Creates an advanced Logical Backup as ZIP\nwith an UFD File for PA.",
                            "Try to reconstruct parts of the device-filesystem",
                            "Show backup options for rooted or vulnerable\n(temporarily rootable) devices."]

        self.menu_textbox = []
        for btn in self.menu_buttons:
            self.menu_textbox.append(ctk.CTkLabel(self.dynamic_frame, width=right_content, height=70, font=self.stfont, anchor="w", justify="left"))
        r=1
        i=0
        for btn in self.menu_buttons:
            btn.grid(row=r,column=0, padx=30, pady=10)
            self.menu_textbox[i].grid(row=r,column=1, padx=10, pady=10)
            self.menu_textbox[i].configure(text=self.menu_text[i])
            r+=1
            i+=1

        ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, command=self.show_main_menu).grid(row=r, column=1, padx=10, pady=10, sticky="e" )

    #Log Menu
    def show_log_menu(self):
        self.skip = ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont)
        self.skip.grid(row=0, column=0, columnspan=2, sticky="w")
        if self.sdb_info is not None:
            self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="DLOG (Dump)", command=lambda: self.show_dlog(), width=200, height=50, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="DLOG (Live)", command=lambda: self.show_dlog(live=True), width=200, height=50, font=self.stfont),
            ]
            self.menu_text = ["Dump the saved DLOG entries.", "Capture the live DLOG entries."]
        else:
            self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Logcat (Dump)", command=lambda: self.switch_menu("LogDump"), width=200, height=50, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Logcat (Live)", command=lambda: self.switch_menu("LogLive"), width=200, height=50, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Dumpsys", command=lambda: self.switch_menu("Dumpsys"), width=200, height=50, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Bugreport", command=lambda: self.switch_menu("BugReport"), width=200, height=50, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="App Ops", command=lambda: self.switch_menu("AppOps"), width=200, height=50, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Intrusion Logs", command=lambda: self.switch_menu("Intrusion"), width=200, height=50, font=self.stfont),
            ]
            self.menu_text = ["Dump the saved logcat entries.\nData usually goes back to the last reboot.",
                          "Capture the live logcat entries.",
                          "Extract Dumpsys informations.",
                          "Collect the Bugreport (Dumpstate)",
                          "Extract App Ops (App Permissions)",
                          "Download the Intrusion Logs from the device.\nThis might require user biometrics."]
        self.menu_textbox = []
        for btn in self.menu_buttons:
            self.menu_textbox.append(ctk.CTkLabel(self.dynamic_frame, width=right_content, height=50, font=self.stfont, anchor="w", justify="left"))
        r=1
        i=0
        for btn in self.menu_buttons:
            btn.grid(row=r,column=0, padx=30, pady=10)
            self.menu_textbox[i].grid(row=r,column=1, padx=10, pady=10)
            self.menu_textbox[i].configure(text=self.menu_text[i])
            r+=1
            i+=1

        ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, command=self.show_main_menu).grid(row=r, column=1, padx=10, pady=10, sticky="e" )

    #Advanced Menu
    def show_advanced_menu(self):
        self.skip = ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont)
        self.skip.grid(row=0, column=0, columnspan=2, sticky="w")
        if self.sdb_info is not None:
            self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Take screenshots", command=lambda: self.switch_menu("ScreenDevice"), width=200, height=70, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Switch to\nFile Operations", fg_color="#2E2E2E", text_color="#DCE4EE", command=lambda: self.switch_menu("DataMenu"), width=200, height=70, font=self.stfont),
            ]
        elif ut == False and aos == False:
            self.menu_buttons = [
                ctk.CTkButton(self.dynamic_frame, text="Take screenshots", command=lambda: self.switch_menu("ScreenDevice"), width=200, height=56, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Chat Capture", command=lambda: self.switch_menu("ShotLoop"), width=200, height=56, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Query Content\nProviders", command=lambda: self.switch_menu("Content"), width=200, height=56, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Identify Forensic\nAgent-Apps", command=lambda: self.switch_menu("FindAgent"), width=200, height=56, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Pull APKs", command=lambda: self.switch_menu("PullAPKs"), width=200, height=56, font=self.stfont),
                ctk.CTkButton(self.dynamic_frame, text="Switch to\nFile Operations", fg_color="#2E2E2E", text_color="#DCE4EE", command=lambda: self.switch_menu("DataMenu"), width=200, height=56, font=self.stfont),
            ]
        else:
            self.menu_buttons = [
            ctk.CTkButton(self.dynamic_frame, text="Take screenshots", command=lambda: self.switch_menu("ScreenDevice"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Chat Capture", command=lambda: self.switch_menu("ShotLoop"), width=200, height=70, font=self.stfont, state="disabled"),
            ctk.CTkButton(self.dynamic_frame, text="Query Content\nProviders", command=lambda: self.switch_menu("Content"), width=200, height=70, font=self.stfont, state="disabled"),
            ctk.CTkButton(self.dynamic_frame, text="Switch to\nFile Operations", fg_color="#2E2E2E", text_color="#DCE4EE", command=lambda: self.switch_menu("DataMenu"), width=200, height=70, font=self.stfont),
            ]
        if self.sdb_info is not None:
            self.menu_text = ["Take screenshots from device screen.\nScreenshots will be saved under \"screenshots\"\nas PNG.",
                              "Show options for operations with\nexisting backups."]
        elif ut == False and aos == False:
            self.menu_text = ["Take screenshots from device screen.\nScreenshots will be saved under \"screenshots\"\nas PNG.",
                              "Loop through a chat taking screenshots.",
                              "Query Data from Content Providers\nas txt or json. (calls, sms, contacts, ...)",
                              "Find known Agent-Apps used by forensic\nsoftware products.",
                              "Pull the APK files of the user-installed apps\nwith an inventory (versions, signer, SHA-256).",
                              "Show options for operations with\nexisting backups."]
        else:
            self.menu_text = ["Take screenshots from device screen.\nScreenshots will be saved under \"screenshots\"\nas PNG.",
                              "Loop through a chat taking screenshots.",
                              "Query Data from Content Providers\nas txt or json. (calls, sms, contacts, ...)",
                              "Show options for operations with\nexisting backups."]
        self.menu_textbox = []
        row_height = 56 if len(self.menu_buttons) > 5 else 70
        for btn in self.menu_buttons:
            self.menu_textbox.append(ctk.CTkLabel(self.dynamic_frame, width=right_content, height=row_height, font=self.stfont, anchor="w", justify="left"))
        r=1
        i=0
        for btn in self.menu_buttons:
            btn.grid(row=r,column=0, padx=30, pady=10 if row_height == 70 else 7)
            self.menu_textbox[i].grid(row=r,column=1, padx=10, pady=10 if row_height == 70 else 7)
            self.menu_textbox[i].configure(text=self.menu_text[i])
            r+=1
            i+=1

        ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, command=self.show_main_menu).grid(row=r, column=1, padx=10, pady=10, sticky="e" )

    #Exploits Menu
    def show_exploit_menu(self):
        self.skip = ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont)
        self.skip.grid(row=0, column=0, columnspan=2, sticky="w")
        self.menu_buttons = [
        ctk.CTkButton(self.dynamic_frame, text="CVE-2024-0044 ", command=lambda: self.switch_menu("2024_0044"), width=200, height=50, font=self.stfont),
        ctk.CTkButton(self.dynamic_frame, text="CVE-2024-31317", command=lambda: self.switch_menu("2024_31317"), width=200, height=50, font=self.stfont),
        ctk.CTkButton(self.dynamic_frame, text="CVE-2020-0069 ", command=lambda: self.switch_menu("2020_0069"), width=200, height=50, font=self.stfont),
        ctk.CTkButton(self.dynamic_frame, text="CVE-2016-5195 ", command=lambda: self.switch_menu("2016_5195"), width=200, height=50, font=self.stfont),
        ctk.CTkButton(self.dynamic_frame, text="CVE-2016-10277 ", command=lambda: self.switch_menu("2016_10277"), width=200, height=50, font=self.stfont),
        ]
        self.menu_text = ["Android 12 & 13 with SPL < 03/2024 - Gains access\nto app sandboxes by installing a dummy app.",
                          "Android 9 - 11 with SPL < 06/2024 - Gains system-user\nshell access through a zygote attack.",
                          "Android < 10 with SPL < 03/2020 - Gains temp-root on\nMediaTek devices. (MT67xx, MT816x, MT817x, MT6580)",
                          "Android < 7 with SPL < 11/2016 - Gains temp-root on\ndevices with Kernel versions between 3.4 and 4.4",
                          "Android < 7 with SPL < 06/2017 - Gains temp-root on\nsome Motorola devices (XT1033, XT1040, XT1068, ...)"]

        self.menu_textbox = []
        for btn in self.menu_buttons:
            self.menu_textbox.append(ctk.CTkLabel(self.dynamic_frame, width=right_content, height=50, font=self.stfont, anchor="w", justify="left"))
        r=1
        i=0
        for btn in self.menu_buttons:
            btn.grid(row=r,column=0, padx=30, pady=10)
            self.menu_textbox[i].grid(row=r,column=1, padx=10, pady=10)
            self.menu_textbox[i].configure(text=self.menu_text[i])
            r+=1
            i+=1

        ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, command=self.show_main_menu).grid(row=r, column=1, padx=10, pady=10, sticky="e" )



    def _root_context(self):
        return root_methods.RootContext(software, spl, d_platform, fingerprint,
                                        model, sku, abi, fb_found != "not found")

    def _check_existing_root(self):
        """Preserve the adbd-root and su permission checks before acquisition."""
        global show_root, c_su
        if whoami == "root":
            show_root = True
            try:
                if adb_call(device.shell, "echo 'whoami' | su").strip() == "whoami":
                    c_su = True
            except Exception:
                pass
            return True
        self.text.configure(text="Please allow the following superuser request on the device.")
        self.change.set(0)
        threading.Thread(target=lambda: has_root(self.change)).start()
        self.wait_variable(self.change)
        show_root = self.change.get() == 1
        if not show_root:
            self._root_not_confirmed()
        return show_root

    def _root_not_confirmed(self):
        self.text.configure(text="Root access has not been confirmed.")
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))

    def _run_root_method(self, method, context, skipped):
        global show_root, initroot, mtk_su, dshell
        self.choose = ctk.BooleanVar(self, False)
        self.text.configure(text=method.prompt)
        self.yesb = ctk.CTkButton(self.dynamic_frame, text="YES", font=self.stfont, command=lambda: self.choose.set(True))
        self.yesb.pack(side="left", pady=(20,330), padx=140)
        self.nob = ctk.CTkButton(self.dynamic_frame, text="NO", font=self.stfont, command=lambda: self.choose.set(False))
        self.nob.pack(side="left", pady=(20,330))
        self.wait_variable(self.choose)
        self.yesb.pack_forget()
        self.nob.pack_forget()
        if not self.choose.get():
            self.switch_menu("AcqMenu")
            return False
        self.text.configure(text=method.progress)
        self.change.set(0)
        runtime = SimpleNamespace(change=self.change, text=self.text,
                                  initroot_device=self.check_initroot,
                                  workers={"initroot": temp_initroot,
                                           "mtk_su": temp_mtk_su,
                                           "dshell": temp_dirty_cow})
        def execute():
            try:
                method.run(context, runtime)
            except Exception as exc:
                log(f"Root method {method.key} failed: {exc}")
                self.change.set(2)
        threading.Thread(target=execute).start()
        self.wait_variable(self.change)
        if self.change.get() == 1:
            show_root = True
            initroot = method.success_flag == "initroot"
            mtk_su = method.success_flag == "mtk_su"
            dshell = method.success_flag == "dshell"
            return True
        self.text.configure(text=method.failure)
        skipped = frozenset(skipped) | {method.key}
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=20))
        self.after(110, lambda: ctk.CTkButton(self.dynamic_frame, text="Next Exploit", font=self.stfont, command=lambda: self.switch_menu("CheckRoot", skipped_methods=skipped)).pack())
        return False

    # Show the Check Root; legacy skip arguments remain compatible with callers.
    def show_check_root(self, skip_2016_10277=False, skip_2020_0069=False,
                        skip_2016_5195=False, skipped_methods=()):
        global mtk_su
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Checking the root state ...", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.change = ctk.IntVar(self, 0)
        if not show_root:
            mtk_su = False
            if whoami == "root" or su_app is not None:
                if not self._check_existing_root():
                    return
            else:
                skipped = set(skipped_methods)
                for flag, key in ((skip_2016_10277, "initroot"),
                                  (skip_2020_0069, "mtk_su"),
                                  (skip_2016_5195, "dirtycow")):
                    if flag:
                        skipped.add(key)
                methods, order = root_methods.load_methods()
                context = self._root_context()
                method = root_methods.select_method(context, methods, order, skipped)
                if method is not None:
                    if context.patch_missing:
                        log(f"Root method {method.key}: security patch level unavailable on legacy Android; "
                            "offering an attempt, vulnerability is not confirmed.")
                    if not self._run_root_method(method, context, skipped):
                        return
                else:
                    log("No su-manager found.")
                    if not self._check_existing_root():
                        return
        self.after(100, lambda: self.switch_menu("RootAcq"))

    # CVE-2016-10277 Initroot - Check
    def show_2016_10277(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Checking compatibility ...", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        global show_root
        global initroot
        m_init_device = self.check_initroot()
        if fb_found == "not found":
            self.text.configure(text="Fastboot was not found on this PC.\nMake sure it is installed and added to PATH.")
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
            return

        self.change = ctk.IntVar(self, 0)
        if m_init_device:
            self.choose = ctk.BooleanVar(self, False)
            self.text.configure(text="This device may be vulnerable to CVE-2016-10277 (initroot).\nFor temporary root access, a custom initramfs can be loaded via fastboot.\nThere is a risk of causing a bootloop.\n\nDo you want to continue?")
            self.yesb = ctk.CTkButton(self.dynamic_frame, text="YES", font=self.stfont, command=lambda: self.choose.set(True))
            self.yesb.pack(side="left", pady=(20,330), padx=140)
            self.nob = ctk.CTkButton(self.dynamic_frame, text="NO", font=self.stfont, command=lambda: self.choose.set(False))
            self.nob.pack(side="left", pady=(20,330))
            self.wait_variable(self.choose)
            self.yesb.pack_forget()
            self.nob.pack_forget()
            if self.choose.get() == True:
                self.text.configure(text="Attempt to gain temp-root via CVE-2016-10277 (initroot).\nPlease Wait ...")
                check_ir = threading.Thread(target=lambda:temp_initroot(self.change, self.text, m_init_device))
                check_ir.start()
                print("initroot tried")
                self.wait_variable(self.change)
                if self.change.get() == 1:
                    show_root = True
                    initroot = True
                    self.after(100, lambda: self.switch_menu("RootAcq"))
                    return
                else:
                    self.text.configure(text="Root access has not been gained.")
                    self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
                    return
            else:
                self.switch_menu("Exploits")
                return
        else:
            self.text.configure(text="This device isn't vulnerable to CVE-2016-10277.", anchor="center")
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
            return

    def show_2016_10277_undo(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Please wait ...", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        global show_root
        m_init_device = self.check_initroot()
        if fb_found == "not found":
            self.text.configure(text="Fastboot was not found on this PC.\nMake sure it is installed and added to PATH.")
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))
            return

        self.change = ctk.IntVar(self, 0)
        self.choose = ctk.BooleanVar(self, False)
        self.text.configure(text="This process resets the initramfs address and prevents a bootloop\nafter the device restarts. To do this, the device is put back into\nFastboot mode.\n\nDo you want to continue?")
        self.yesb = ctk.CTkButton(self.dynamic_frame, text="YES", font=self.stfont, command=lambda: self.choose.set(True))
        self.yesb.pack(side="left", pady=(20,330), padx=140)
        self.nob = ctk.CTkButton(self.dynamic_frame, text="NO", font=self.stfont, command=lambda: self.choose.set(False))
        self.nob.pack(side="left", pady=(20,330))
        self.wait_variable(self.choose)
        self.yesb.pack_forget()
        self.nob.pack_forget()
        self.text.configure(text="Reboot to fastboot.\nPlease Wait ...")
        check_ir = threading.Thread(target=lambda:fix_initroot_bootloop(self.change, self.text))
        check_ir.start()
        self.wait_variable(self.change)
        self.after(100, self.show_noadbserver)
        return



    # CVE-2016-0069 Dirty-COW - Check
    def show_2016_5195(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Checking compatibility ...", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        global show_root
        global dcow
        dcow = False
        self.change = ctk.IntVar(self, 0)
        if int(software.split(".")[0]) < 7 and self._root_context().patch_before("2016-11-06"):
            self.choose = ctk.BooleanVar(self, False)
            self.text.configure(text="This device may be vulnerable to CVE-2016-5195 (Dirty COW).\nFor temporary root access, an executable can be copied to the device's\ntmp directory and executed.\n\nDo you want to continue?")
            self.yesb = ctk.CTkButton(self.dynamic_frame, text="YES", font=self.stfont, command=lambda: self.choose.set(True))
            self.yesb.pack(side="left", pady=(20,330), padx=140)
            self.nob = ctk.CTkButton(self.dynamic_frame, text="NO", font=self.stfont, command=lambda: self.choose.set(False))
            self.nob.pack(side="left", pady=(20,330))
            self.wait_variable(self.choose)
            self.yesb.pack_forget()
            self.nob.pack_forget()
            if self.choose.get() == True:
                self.text.configure(text="Attempt to gain temp-root via CVE-2016-0069 (Dirty COW).\nPlease Wait ...")
                check_su = threading.Thread(target=lambda:temp_dirty_cow(self.change))
                check_su.start()
                print("dirty cow tried")
                self.wait_variable(self.change)
                if self.change.get() == 1:
                    show_root = True
                    mtk_su = True
                    self.after(100, lambda: self.switch_menu("RootAcq"))
                    return
                else:
                    self.text.configure(text="Root access has not been gained.\nDue to the nature of this process, another attempt may be successful.")
                    self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
                    return
            else:
                self.switch_menu("Exploits")
                return
        else:
            self.text.configure(text="This device isn't vulnerable to CVE-2016-5195.", anchor="center")
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
            return


    # CVE-2020-0069 MTK-SU - Check
    def show_2020_0069(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Checking compatibility ...", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        mtk_vers = ("MT67", "MT816", "MT817", "MT6580")
        global show_root
        global mtk_su
        mtk_su = False
        self.change = ctk.IntVar(self, 0)

        if d_platform.upper().startswith(mtk_vers):
            if int(software.split(".")[0]) < 10 and self._root_context().patch_before("2020-03-01"):
                self.choose = ctk.BooleanVar(self, False)
                self.text.configure(text="This device may be vulnerable to CVE-2020-0069 (mtk-su).\nFor temporary root access, mtk-su can be copied to the device's\ntmp directory and executed.\n\nDo you want to continue?")
                self.yesb = ctk.CTkButton(self.dynamic_frame, text="YES", font=self.stfont, command=lambda: self.choose.set(True))
                self.yesb.pack(side="left", pady=(20,330), padx=140)
                self.nob = ctk.CTkButton(self.dynamic_frame, text="NO", font=self.stfont, command=lambda: self.choose.set(False))
                self.nob.pack(side="left", pady=(20,330))
                self.wait_variable(self.choose)
                self.yesb.pack_forget()
                self.nob.pack_forget()
                if self.choose.get() == True:
                    self.text.configure(text="Attempt to gain temp-root via CVE-2020-0069 (mtk-su).\nPlease Wait ...")
                    check_su = threading.Thread(target=lambda:temp_mtk_su(self.change))
                    check_su.start()
                    print("mtk-su tried")
                    self.wait_variable(self.change)
                    if self.change.get() == 1:
                        show_root = True
                        mtk_su = True
                        self.after(100, lambda: self.switch_menu("RootAcq"))
                        return
                    else:
                        self.text.configure(text="Root access has not been gained.\nDue to the nature of this process, another attempt may be successful.")
                        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
                        return
                else:
                    self.switch_menu("Exploits")
                    return
            else:
                self.text.configure(text="This device isn't vulnerable to CVE-2020-0069.", anchor="center")
                self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
                return
        else:
            self.text.configure(text="This device isn't vulnerable to CVE-2020-0069.", anchor="center")
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
            return

    # CVE-2024-03137 (Zygote Attack)
    def show_2024_31317(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Checking compatibility ...", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.change = ctk.IntVar(self, 0)
        if int(software.split(".")[0]) in range(9,12) or int(software.split(".")[0]) in range(12,14) and self._root_context().patch_before("2024-06-01"):
            zip_path = f'System_{snr}_{str(datetime.now().strftime("%Y_%m_%d_%H_%M_%S"))}.zip'
            self.change.set(0)
            self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20, font=self.stfont, anchor="w", justify="left")
            self.prog_text.pack()
            self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
            self.progress.pack()
            self.progress.start()
            self.pull_zygote = threading.Thread(target=lambda: exploits.cve_2024_31317(device=device, log=log, software=software, all_apps=all_apps, zip_path=zip_path, text=self.text, prog_text=self.prog_text, change=self.change))
            self.pull_zygote.start()
            self.wait_variable(self.change)
            self.prog_text.pack_forget()
            self.progress.pack_forget()
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
            return

        else:
            self.text.configure(text="This device isn't vulnerable to CVE-2024-31317.", anchor="center")
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
            return

    # CVE-2024-044 (App Impersonation)
    def show_2024_0044(self):

        def cve_selected(listbox):
            selected_indices = listbox.curselection()
            selected_items = [listbox.get(i) for i in selected_indices]
            try:
                sel_list = list(selected_items)
                print(sel_list)
            except:
                sel_list = []
            self.selectframe.pack_forget()
            self.textframe.pack_forget()
            ctk.CTkLabel(self.dynamic_frame, text="", height=30, width=585, font=("standard",24), justify="left").pack()
            self.text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=60, font=self.stfont, anchor="w", justify="left")
            self.text.pack(anchor="center", pady=25)
            if sel_list == []:
                self.text.configure(text="Choose at least one package.", anchor="center")
                self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
                return
            else:
                self.change.set(0)
                self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20, font=self.stfont, anchor="w", justify="left")
                self.prog_text.pack()
                self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
                self.progress.pack()
                self.progress.start()
                self.pull_cve_apps = threading.Thread(target=lambda: exploits.cve_2024_0044(device=device, log=log, zip_path=zip_path, text=self.text, prog_text=self.prog_text, change=self.change, selection=sel_list))
                self.pull_cve_apps.start()
                self.wait_variable(self.change)
                self.prog_text.pack_forget()
                self.progress.pack_forget()
                self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
                return

        def fill_list(app_list, listbox):
            listbox.select_clear(0, tk.END)
            var = tk.StringVar(value=app_list)
            listbox.configure(listvariable=var)
        pkg_list = [pkg for pkg, installer in apps]
        system_apps = [app for app in all_apps if app not in pkg_list]

        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        self.tlabel = ctk.CTkLabel(self.dynamic_frame, text="CVE-2024-0044 - App Extraction", height=60, width=585, font=("standard",24), justify="left")
        self.tlabel.pack(pady=10)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Checking compatibility ...", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.change = ctk.IntVar(self, 0)
        if int(software.split(".")[0]) in range(12,14) and self._root_context().patch_before("2024-03-01"):
            zip_path = f'App_Extration_{snr}_{str(datetime.now().strftime("%Y_%m_%d_%H_%M_%S"))}.zip'
            self.tlabel.configure(height=30)
            self.text.pack_forget()
            self.selectframe = ctk.CTkFrame(self.dynamic_frame, width=400, height=380, corner_radius=0, fg_color="transparent")
            self.textframe = ctk.CTkFrame(self.dynamic_frame, width=200, height=380, corner_radius=0, fg_color="transparent")
            self.selectframe.pack(side="left", pady=20, padx=30)
            self.selectframe.pack_propagate(False)
            available_width = self.selectframe.winfo_width()
            available_height = self.selectframe.winfo_height()
            container = tk.Frame(self.selectframe, width=available_width, height=available_height, bg="")
            container.pack(side="left", fill="both", expand=True)
            container.pack_propagate(False)
            self.textframe.pack(side="left", pady=20, fill="both", expand=True)
            self.textframe.pack_propagate(False)
            self.applistbox = tk.Listbox(container, font=self.selectframe._apply_font_scaling(self.stfont), width=int(200*scaling), height=int(380*scaling),
                                            bg="#2E2E2E", fg="#abb3bd", selectbackground="#195727",
                                            selectforeground="#80FD9C", highlightthickness=0,
                                            borderwidth=0, relief="flat", activestyle="none",
                                            exportselection=False, selectmode=tk.MULTIPLE)
            self.applistbox.pack(side="left", fill="both", expand=True)
            self.appscrollbar = ctk.CTkScrollbar(self.selectframe, width=16, height=380, orientation="vertical", corner_radius=0, command=self.applistbox.yview)
            self.appscrollbar.pack(side="right")
            self.applistbox.config(yscrollcommand=self.appscrollbar.set)
            fill_list(all_apps, self.applistbox)
            self.scopetext = ctk.CTkLabel(self.textframe, text="\nScope:", height=20, width=40, font=self.stfont, justify="left").pack(anchor="w", pady=10)
            self.allbutton = ctk.CTkButton(self.textframe, text="All Apps", font=self.stfont, command=lambda: fill_list(all_apps, self.applistbox))
            self.allbutton.pack(pady=5, ipadx=0, anchor="w")
            self.systembutton = ctk.CTkButton(self.textframe, text="System", font=self.stfont, command=lambda: fill_list(system_apps, self.applistbox))
            self.systembutton.pack(pady=5, ipadx=0, anchor="w")
            self.tpbutton = ctk.CTkButton(self.textframe, text="Third-Party", font=self.stfont, command=lambda: fill_list(pkg_list, self.applistbox))
            self.tpbutton.pack(pady=5, ipadx=0, anchor="w")
            self.selectiontext = ctk.CTkLabel(self.textframe, text="Selection:", height=10, width=40, font=self.stfont, justify="left").pack(anchor="w", pady=10)
            self.allsbutton = ctk.CTkButton(self.textframe, text="Select All", font=self.stfont, command=lambda: self.applistbox.select_set(0, tk.END))
            self.allsbutton.pack(pady=5, ipadx=0, anchor="w")
            self.nonebutton = ctk.CTkButton(self.textframe, text="Select None", font=self.stfont, command=lambda: self.applistbox.select_clear(0, tk.END))
            self.nonebutton.pack(pady=5, ipadx=0, anchor="w")
            self.extractiontext = ctk.CTkLabel(self.textframe, text="Extraction:", height=10, width=40, font=self.stfont, justify="left").pack(anchor="w", pady=10)
            self.startbutton = ctk.CTkButton(self.textframe, text="Extract", font=self.stfont, command=lambda: cve_selected(self.applistbox))
            self.startbutton.pack(pady=5, ipadx=0, anchor="w")
            self.abortbutton = ctk.CTkButton(self.textframe, text="Back", fg_color="#8c2c27", text_color="#DCE4EE", font=self.stfont, command=lambda: self.switch_menu("Exploits"))
            self.abortbutton.pack(pady=5, ipadx=0, anchor="w")

        else:
            self.text.configure(text="\n\nThis device isn't vulnerable to CVE-2024-0044.", anchor="center")
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("Exploits")).pack(pady=40))
            return

    def check_initroot(self):
        return root_methods.initroot_device(self._root_context())

    #Show rooted Backup Options
    def show_root_acq_menu(self):
        self.skip = ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont)
        self.skip.grid(row=0, column=0, columnspan=2, sticky="w")

        self.menu_buttons = [
            ctk.CTkButton(self.dynamic_frame, text="Filesystem Backup\nMethod 1", command=lambda: self.switch_menu("RootFFS"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Filesystem Backup\nMethod 2", command=lambda: self.switch_menu("TarRootFFS"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Physical Backup", command=lambda: self.switch_menu("Physical"), width=200, height=70, font=self.stfont),
        ]

        self.menu_text = [
            "Creates a FFS Backup of an already\nrooted Device. (As Zip - more reliable)",
            "Creates a FFS Backup of an already\nrooted Device. (As Tar - faster)",
            "Creates a physical Backup of an already\nrooted Device.",
        ]

        #Disable FFS methods if dshell is active
        if dshell:
            self.menu_buttons[0].configure(state="disabled")
            self.menu_buttons[1].configure(state="disabled")

        #Disable ZIP FFS on Android < 5
        if int(software.split(".")[0]) < 5:
            self.menu_buttons[0].configure(state="disabled")

        #Physical Backup warning if device is encrypted
        if not dshell and crypt_on != "unencrypted":
            self.menu_buttons[2].configure(fg_color="#8c2c27", text_color="#DCE4EE")
            if crypt_on == "encrypted":
                self.menu_text[2] = "Creates a physical Backup of a rooted Device.\n(Device is encrypted - the dump may be unusable!)"
            else:
                self.menu_text[2] = "Creates a physical Backup of a rooted Device.\n(Device may be encrypted)"

        #Additional option for initroot
        if initroot:
            self.menu_buttons.append(ctk.CTkButton(self.dynamic_frame, text="Reset initramfs Value", command=lambda: self.switch_menu("2016_10277_undo"), width=200, height=70, font=self.stfont))
            self.menu_text.append("Perform this operation after successfully\nbacking up the data to prevent a bootloop\nafter restarting.")

        self.menu_textbox = []
        for r, (btn, description) in enumerate(zip(self.menu_buttons, self.menu_text), start=1):
            btn.grid(row=r, column=0, padx=30, pady=10)
            label = ctk.CTkLabel(self.dynamic_frame, text=description, width=right_content, height=70, font=self.stfont, anchor="w", justify="left")
            label.grid(row=r, column=1, padx=10, pady=10)
            self.menu_textbox.append(label)

        ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, command=self.show_main_menu).grid(row=len(self.menu_buttons) + 1, column=1, padx=10, pady=10, sticky="e")

    def show_dlog(self, live=False):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        entry = self.sdb_info[0]
        filename = f"dlog_live_{snr}.txt" if live else f"dlog_{snr}.txt"
        destination = pathlib.Path.cwd() / filename
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        title = "DLOG (Live)" if live else "DLOG (Dump)"
        ctk.CTkLabel(self.dynamic_frame, text=title, height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        prompt = 'Capturing the live DLOG entries.\nPress "Back" to stop.' if live else "Dumping the stored DLOG entries.\nThis may take a while."
        self.text = ctk.CTkLabel(self.dynamic_frame, text=prompt, width=585, height=60, font=self.stfont, anchor="w", justify="left", wraplength=540)
        self.text.pack(anchor="center", pady=25)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack(pady=30 if live else 0)
        stop = threading.Event()
        updates = queue.Queue()
        self.dlog_stop = stop
        if live:
            control = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=stop.set)
            control.pack()
        else:
            control = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
            control.pack()
            control.start()

        def capture():
            try:
                samsung_sdb.save_dlog(entry, destination, live, stop, lambda count: updates.put(("entries", count)))
            except Exception as error:
                log(f"{title} failed: {error}")
                updates.put(("done", str(error)))
            else:
                log(f"Saved {title}: {filename}")
                updates.put(("done", None))

        def show_updates():
            while True:
                try:
                    kind, value = updates.get_nowait()
                except queue.Empty:
                    self.after(100, show_updates)
                    return
                if kind == "entries":
                    self.prog_text.configure(text=f"{value} entries written.")
                    continue
                self.dlog_stop = None
                if not live:
                    control.stop()
                control.pack_forget()
                self.prog_text.pack_forget()
                if value is None:
                    self.text.configure(text=f"The DLOG entries were saved under:\n{filename}")
                else:
                    self.text.configure(text=f"{title} incomplete.\n{value}")
                ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("LogMenu")).pack(pady=40)
                return

        self.dlog_worker = threading.Thread(target=capture)
        self.dlog_worker.start()
        self.after(100, show_updates)

    #Show the Logcat-Dump Menu
    def show_logcat_dump(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Logcat (Dump)", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Dumping the stored logcat entries.\nThis may take a while.", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.change = ctk.IntVar(self, 0)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
        self.progress.pack()
        self.progress.start()
        self.get_logdump = threading.Thread(target=lambda: dump_logcat(self.change))
        self.get_logdump.start()
        self.wait_variable(self.change)
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        self.text.configure(text=f"The stored Logcat entries were saved under: logcat_{snr}.txt")
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("LogMenu")).pack(pady=40))

    #Show the Live-Logcat-Dump Menu
    def show_logcat_live(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Logcat (Live)", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Capturing the Live Logcat Entries.\nPress \"Abort\" to stop.", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.change = ctk.IntVar(self, 0)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack(pady=30)
        self.abortb = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=lambda: stop_logcat_event.set())
        self.abortb.pack()
        self.get_logdump = threading.Thread(target=lambda: live_logcat(self.change, self.prog_text))
        self.get_logdump.start()
        self.wait_variable(self.change)
        self.prog_text.pack_forget()
        self.abortb.pack_forget()
        self.text.configure(text=f"The stored Logcat entries were saved under: logcat_live_{snr}.txt")
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("LogMenu")).pack(pady=40))

    #Show the Dumpsys-Dump Menu
    def show_dumpsys_dump(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Extract Dumpsys", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Extracting Dumpsys information.\nThis may take a while.", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.change = ctk.IntVar(self, 0)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
        self.progress.pack()
        self.progress.start()
        self.get_logdump = threading.Thread(target=lambda: dump_dumpsys(self.change))
        self.get_logdump.start()
        self.wait_variable(self.change)
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        self.text.configure(text=f"Dumpsys saved under: dumpsys_{snr}.txt")
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("LogMenu")).pack(pady=40))

    #Show the Intrusion Logs Screen
    def show_intrusion(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Intrusion Logs", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        if aapm == "1":
            self.text = ctk.CTkLabel(self.dynamic_frame, text="On the device, please scroll to the bottom of the now open settings page and\ntap “Access Logs”. On the next page, tap “Download and decrypt.” Confirm with\nuser biometrics or PIN.", width=585, height=40, font=self.stfont, anchor="w", justify="left")
            self.text.pack(anchor="center", pady=15)
            self.intrusion_image = ctk.CTkImage(dark_image=Image.open(os.path.join(os.path.dirname(__file__), "assets" , "intrusion.png")), size=(540, 235))
            self.intrusionlabel = ctk.CTkLabel(self.dynamic_frame, image=self.intrusion_image, text=" ", width=540, height=235, font=self.stfont, anchor="w", justify="left")
            self.intrusionlabel.pack()
            self.change = ctk.IntVar(self, 0)
            self.backb = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, command=lambda: (self.change.set(2), self.switch_menu("LogMenu")))
            self.backb.pack(pady=20)
            self.get_intrusion = threading.Thread(target=lambda: self.capture_intrusion())
            self.get_intrusion.start()


        else:
            self.text = ctk.CTkLabel(self.dynamic_frame, text="Advanced Protection Mode is inactive.\nIntrusion Logs are not available for this device.", width=585, height=60, font=self.stfont, anchor="w", justify="left")
            self.text.pack(anchor="center", pady=25)
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("LogMenu")).pack(pady=40))

    def capture_intrusion(self):
        adb_call(device.shell, "am start -n com.google.android.gms/.intrusiondetection.ui.retrieval.IntrusionDetectionRetrievalActivity")
        def pull_logs(logfiles):
            self.change.set(1)
            for file in logfiles:
                fileout = PurePosixPath(file).name
                adb_call(device.sync.pull, file, fileout)
            self.after(100)
            self.text.configure(text="All log files have been downloaded.")
            self.backb.pack_forget()
            self.pull_button.pack_forget()
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("LogMenu")).pack(pady=40))
            return

        files_before = set(adb_call(device.shell, r"find '/sdcard/Download/Intrusion Logging/'").splitlines())
        new_file = False
        filenames = ""
        logfiles = []
        self.filelist = ctk.CTkTextbox(self.dynamic_frame, width=585, height=100)
        while self.change.get() == 0:
            time.sleep(1)
            files = set(adb_call(device.shell, r"find '/sdcard/Download/Intrusion Logging/'").splitlines())
            new_files = files - files_before
            if new_files:
                for file in sorted(new_files):
                    if file not in logfiles:
                        if filenames:
                            filenames += "\n"
                        filenames += PurePosixPath(file).name
                        logfiles.append(file)
                        self.text.configure(text=f"A new intrusion log file has been generated. If you want\nto generate logs for other listed devices, you can do so now.\nOnce the desired logs have been generated, click ”Pull Logfiles.”\n\nFound Logfiles:", height=40)
                        self.filelist.configure(state="normal")
                        self.filelist.delete("1.0", "end")
                        self.filelist.update()
                        self.filelist.insert("end", filenames)
                        self.filelist.configure(state="disabled")
                        self.filelist.update()
                if new_file == False:
                    self.intrusionlabel.pack_forget()
                    self.backb.pack_forget()
                    self.filelist.pack(pady=10)
                    self.filelist.delete("1.0", "end")
                    self.filelist.insert("end", "")
                    self.filelist.configure(state="disabled")
                    self.pull_button = ctk.CTkButton(self.dynamic_frame, text="Pull Logfiles", font=self.stfont, command=lambda: pull_logs(logfiles))
                    self.backb = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, command=lambda: (self.change.set(2), self.switch_menu("LogMenu")))
                    self.pull_button.pack(pady=10)
                    self.backb.pack(pady=10)
                    new_file = True


    #Show the Content Provider screen
    def show_content_dump(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Query Content Providers", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Choose the output format:", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.change = ctk.IntVar(self, 0)
        self.choose = ctk.BooleanVar(self, False)
        self.txtb = ctk.CTkButton(self.dynamic_frame, text="TXT", font=self.stfont, command=lambda: self.choose.set(False))
        self.txtb.pack(pady=10)
        self.jsonb = ctk.CTkButton(self.dynamic_frame, text="JSON", font=self.stfont, command=lambda: self.choose.set(True))
        self.jsonb.pack(pady=10)
        self.abortb = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=lambda: self.switch_menu("AdvMenu"))
        self.abortb.pack(pady=10)
        self.wait_variable(self.choose)
        self.txtb.pack_forget()
        self.jsonb.pack_forget()
        self.abortb.pack_forget()
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="0%", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0)
        self.progress.set(0)
        self.prog_text.configure(text="0%")
        self.progress.pack()
        self.text.configure(text=f"Extracting Data from Content Providers.\nThis may take some time.")
        outformat = self.choose.get()
        self.get_content = threading.Thread(target=lambda: query_content(self.change, self.text, self.progress, self.prog_text, json_out=outformat))
        self.get_content.start()
        self.wait_variable(self.change)
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        self.text.configure(text=f"The Content Provider entries were saved under:\ncontent_provider_{snr}")
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AdvMenu")).pack(pady=40))

    #Show the Root FFS Screen (Zip)
    def show_root_ffs(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Filesystem Backup", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Extracting available files from the device filesystem.", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.change = ctk.IntVar(self, 0)
        now = datetime.now()
        case_begin = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        log("Started FFS Backup")
        record = start_record("Full Filesystem (Zip)")
        filename = f'FFS_{snr}_{str(datetime.now().strftime("%Y_%m_%d_%H_%M_%S"))}'
        zip_path = f'{filename}.zip'
        case_json_name = f'{filename}.case.json'

        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
        self.progress.pack()
        self.progress.start()
        if not ffs_ui_job(self, zip_path, "zip"):
            end_record(record, path=f"{filename}_acquisition_record.json")
            return
        case_end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.change = ctk.IntVar(self, 0)
        self.text.configure(text="Calculating Zip-Hash. This may take a while.")
        self.zip_ffs_hash = threading.Thread(target=lambda: do_hash_file(self.change, zip_path))
        self.zip_ffs_hash.start()
        self.wait_variable(self.change)
        global f_hash
        case_backup = create_case_backup(bu_fname=zip_path, bu_ext=".zip", bu_desc= "ALEX Full Filesystem (Zip)", type="Logical", method="Full Filesystem", bu_hash=f_hash, case_begin=case_begin, case_end=case_end)
        call_case_json(case_device, case_backup, case_json_name, change=None)
        end_record(record, path=f"{filename}_acquisition_record.json")
        self.text.configure(text="Data Extraction complete.")
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        log(f"FFS Backup complete: {zip_path}")
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))

    #Show the Root FFS Screen (Tar)
    def show_root_tar_ffs(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Filesystem Backup", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Extracting available files from the device filesystem.", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.change = ctk.IntVar(self, 0)
        now = datetime.now()
        case_begin = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        log("Started FFS Backup")
        record = start_record("Full Filesystem (Tar)")
        file_name = f'FFS_{snr}_{str(datetime.now().strftime("%Y_%m_%d_%H_%M_%S"))}'
        tar_path = f'{file_name}.tar'
        case_json_name = f'{file_name}.case.json'
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
        self.progress.pack()
        self.progress.start()
        if not ffs_ui_job(self, tar_path, "tar"):
            end_record(record, path=f"{file_name}_acquisition_record.json")
            return
        case_end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.change = ctk.IntVar(self, 0)
        self.text.configure(text="Calculating Tar-Hash. This may take a while.")
        self.tar_ffs_hash = threading.Thread(target=lambda: do_hash_file(self.change, tar_path))
        self.tar_ffs_hash.start()
        self.wait_variable(self.change)
        global f_hash
        case_backup = create_case_backup(bu_fname=tar_path, bu_ext=".tar", bu_desc= "ALEX Full Filesystem (Tar)", type="Logical", method="Full Filesystem", bu_hash=f_hash, case_begin=case_begin, case_end=case_end)
        call_case_json(case_device, case_backup, case_json_name, change=None)
        end_record(record, path=f"{file_name}_acquisition_record.json")
        self.text.configure(text="Data Extraction complete.")
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        log(f"FFS Backup complete: {tar_path}")
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))

    #Show the "Pull sdcard" screen
    def show_pull_data(self, partial=False):
        if self.sdb_info is not None:
            self.show_sdb_acquisition(partial)
            return
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Extract internal Data", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Preparing Data Extraction ...", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        global data_size
        total_size = 1
        data_size = 0
        if ut == False:
            data_path = "/sdcard/"
        else:
            data_path = adb_call(device.shell, "echo $HOME") + "/"
        self.change = ctk.IntVar(self, 0)
        self.get_dsize = threading.Thread(target=lambda: get_data_size(data_path, self.change))
        self.get_dsize.start()
        self.wait_variable(self.change)
        record = start_record(f"Pull of {data_path}")
        folder = f'Data_{snr}_{str(datetime.now().strftime("%Y_%m_%d_%H_%M_%S"))}'
        zip_path = f"{folder}.zip"
        zip = zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED, compresslevel=1)
        try: os.mkdir(folder)
        except: pass
        self.change.set(0)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="0%", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0)
        self.progress.set(0)
        self.prog_text.configure(text="0%")
        self.progress.pack()
        self.pull_data = threading.Thread(target=lambda: pull_dir_mod(device.sync, data_path, folder, text=self.text, prog_text=self.prog_text, progress=self.progress, change=self.change, zip=zip))
        self.pull_data.start()
        self.wait_variable(self.change)
        if self.change.get() == 1:
            zip.close()
            try: shutil.rmtree(folder)
            except: pass
            self.text.configure(text="Data Extraction complete.")
        elif self.change.get() == 3:
            self.text.configure(text="The output drive is full. Data Extraction stopped.")
        else:
            self.text.configure(text="Data Extraction incomplete.")
        end_record(record, zip_path, "ALEX_acquisition_record.json")
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))


    def show_sdb_acquisition(self, partial):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        title = "Partial Filesystem" if partial else "Pull Home Folder"
        suffix = "partial_fs" if partial else "home"
        identifier = snr
        entry, fields = self.sdb_info
        output = pathlib.Path.cwd()
        name = f'{identifier}_{suffix}_{datetime.now().strftime("%Y_%m_%d_%H_%M_%S")}'
        extension = ".tar" if partial else ".zip"
        archive_path = output / f"{name}{extension}"
        case_path = output / f"{name}.case.json"
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text=title, height=60, width=585, font=("standard",24)).pack(pady=20)
        status = ctk.CTkLabel(self.dynamic_frame, text="Preparing Data Extraction ...", width=585, height=60, font=self.stfont, anchor="w", justify="left", wraplength=540)
        status.pack(pady=25)
        prog_text = ctk.CTkLabel(self.dynamic_frame, text="0.0 MiB received" if partial else "", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        prog_text.pack()
        progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate")
        progress.pack()
        progress.start()
        updates = queue.Queue()

        def acquire():
            begin = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            try:
                if archive_path.exists() or case_path.exists():
                    raise FileExistsError("An acquisition with this name already exists.")
                with tempfile.TemporaryDirectory(dir=output) as temp_dir:
                    work = pathlib.Path(temp_dir)
                    staged_archive = work / archive_path.name
                    staged_case = work / case_path.name
                    def report_status(message):
                        updates.put(("progress", message))

                    if partial:
                        issue = samsung_sdb.acquire_filesystem_tar(
                            entry, staged_archive, report_status, log,
                            on_received=lambda size: updates.put(("received", size)),
                        )
                    else:
                        issue = samsung_sdb.acquire_zip(entry, staged_archive, report_status, log)
                    updates.put(("progress", f"Calculating {extension[1:].upper()} SHA-256 ..."))
                    with staged_archive.open("rb") as archive:
                        digest = sha256_file(archive)
                    end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    limited = f" {issue}" if issue else ""
                    backup = create_case_backup(staged_archive, extension, f"ALEX SDB {title}.{limited}",
                                                "Logical", title, digest, begin, end)
                    backup["Files"][0]["FileName"] = archive_path.name
                    call_case_json(samsung_sdb.case_device_info(entry, fields, identifier), backup, staged_case)
                    staged_archive.replace(archive_path)
                    try:
                        staged_case.replace(case_path)
                    except OSError:
                        archive_path.unlink()
                        raise
                log(f"Created Backup: {archive_path} SHA256={digest}")
            except samsung_sdb.TarTransferTimeout as error:
                log(f"SDB {title} failed: {error}")
                updates.put(("done", "The extraction ended prematurely. The device stopped responding."))
            except Exception as error:
                log(f"SDB {title} failed: {error}")
                updates.put(("done", f"Data extraction failed. {error}"))
            else:
                updates.put(("done", "Data extraction complete." + (limited if extension == ".zip" else "")))

        def show_updates():
            if not status.winfo_exists():
                return
            while True:
                try:
                    kind, message = updates.get_nowait()
                except queue.Empty:
                    self.after(100, show_updates)
                    return
                if kind == "received":
                    prog_text.configure(text=f"{message / (1024 * 1024):.1f} MiB received")
                    continue
                status.configure(text=message)
                if kind == "done":
                    prog_text.pack_forget()
                    progress.stop()
                    progress.pack_forget()
                    ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40)
                    return

        threading.Thread(target=acquire).start()
        self.after(100, show_updates)

    #Show the ADB Backup screen
    def show_adb_bu(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="ADB Backup", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Please choose what Data to include:", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(pady=15)
        self.incl_shared = ctk.StringVar(value="off")
        self.incl_shared_box = ctk.CTkCheckBox(self.dynamic_frame, text="Include the shared Memory.", variable=self.incl_shared, onvalue="on", offvalue="off")
        self.incl_shared_box.pack(anchor="w", padx= 80, pady=5)
        self.incl_apps = ctk.StringVar(value="on")
        self.incl_apps_box = ctk.CTkCheckBox(self.dynamic_frame, text="Include all available Apps.", variable=self.incl_apps, onvalue="on", offvalue="off")
        self.incl_apps_box.pack(anchor="w", padx= 80, pady=5)
        self.incl_system = ctk.StringVar(value="on")
        self.incl_system_box = ctk.CTkCheckBox(self.dynamic_frame, text="Include System-Apps.", variable=self.incl_system, onvalue="on", offvalue="off")
        self.incl_system_box.pack(anchor="w", padx= 80, pady=5)
        self.change = ctk.IntVar(self, 0)
        self.startb = ctk.CTkButton(self.dynamic_frame, text="Start", font=self.stfont, command=lambda: self.adb_bu(self.change, incl_shared=self.incl_shared.get(), incl_apps=self.incl_apps.get(), incl_system=self.incl_system.get()))
        self.startb.pack(pady=20)
        self.backb = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=lambda: self.switch_menu("AcqMenu"))
        self.backb.pack(pady=5)
        self.wait_variable(self.change)
        if self.change.get() == 1:
            self.text.configure(text="ADB-Backup complete.")
        else:
            self.text.configure(text="ADB-Backup failed.")
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))

    #Show the UFED-Style Backup screen
    def show_ufed_bu(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Logical+ Backup (UFED-Style)", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Please unlock the device and confirm \"Backup my Data\".", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(pady=15)
        total_size = 1
        global data_size
        global bu_pass
        data_size = 0
        log("Started UFED-Style Logical+ Backup")
        record = start_record("UFED-Style Logical+ Backup")
        now = datetime.now()
        case_begin = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        local_timezone = datetime.now(timezone.utc).astimezone().tzinfo
        utc_offset = now.astimezone().utcoffset()
        utc_offset_hours = utc_offset.total_seconds() / 3600
        if utc_offset_hours >= 0:
            sign = "+"
        else:
            sign = "-"
        output_format = "%d/%m/%Y %H:%M:%S"
        starttime = str(now.strftime(output_format)) + " (" + sign + str(int(utc_offset_hours)) + ")"
        ufed_folder = f"{snr}_Advanced_Logical_UFED_Style_{str(datetime.now().strftime('%Y_%m_%d_%H_%M_%S'))}"
        try:
            os.mkdir(ufed_folder)
        except:
            return
        fname = f'{brand}_{model}'
        zip_name = f"{fname}.zip"
        ufd_name = f"{fname}.ufd"
        cjn_name = f"{fname}.case.json"
        zip_path = os.path.join(ufed_folder, zip_name)
        ufd_path = os.path.join(ufed_folder, ufd_name)
        case_json_name = os.path.join(ufed_folder, cjn_name)
        zip = zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED, compresslevel=1)
        self.incl_shared = ctk.StringVar(value="off")
        self.incl_apps = ctk.StringVar(value="on")
        self.incl_system = ctk.StringVar(value="on")
        self.change = ctk.IntVar(self, 0)
        if "watch" not in d_class:
            self.adbu = threading.Thread(target=lambda: self.adb_bu(self.change, incl_shared=self.incl_shared.get(), incl_apps=self.incl_apps.get(), incl_system=self.incl_system.get(), auto_bu=True))
            self.adbu.start()
            self.wait_variable(self.change)
            self.change.set(0)
            self.check_header = threading.Thread(target=lambda: check_bu_pass(bu_file, self.change))
            self.check_header.start()
            self.wait_variable(self.change)
            if self.change.get() == 1:
                bu_pass = None
            elif self.change.get() == 2:
                bu_pass = "12345"                                                                                       #the backup is encrypted: the password ALEX sets or asks the user to enter
            self.prog_text.configure(text="")
            self.change.set(0)
            self.zip_backup = threading.Thread(target=lambda: self.zip_bu(zip, self.text, self.change))
            self.zip_backup.start()
            self.wait_variable(self.change)
        else:
            self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="0%", width=585, height=20, font=self.stfont, anchor="w", justify="left")
            self.prog_text.pack()
            self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0)
            self.progress.set(0)
            self.prog_text.configure(text="0%")
            self.progress.pack()
        data_path = "/sdcard/"

        self.get_dsize = threading.Thread(target=lambda: get_data_size(data_path, self.change))
        self.get_dsize.start()
        self.wait_variable(self.change)
        folder = f'Data_{snr}_{str(datetime.now().strftime("%Y_%m_%d_%H_%M_%S"))}'
        self.change.set(0)
        self.progress.pack_forget()
        self.prog_text.configure(text="0%")
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0)
        self.progress.set(0)
        self.prog_text.configure(text="0%")
        self.progress.pack()
        self.pull_data = threading.Thread(target=lambda: pull_dir_mod(device.sync, data_path, folder, text=self.text, prog_text=self.prog_text, progress=self.progress, change=self.change, zip=zip, mode="ufed"))
        self.pull_data.start()
        self.wait_variable(self.change)
        if self.change.get() in (2, 3):
            if self.change.get() == 3:
                self.text.configure(text="The output drive is full. Advanced Logical Backup stopped.")
            else:
                self.text.configure(text="Advanced Logical Backup failed.")
            self.prog_text.pack_forget()
            self.progress.pack_forget()
            log("UFED-Style Logical+ Backup failed")
            end_record(record, path=os.path.join(ufed_folder, f"{fname}_acquisition_record.json"))
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))
        else:
            zip.close()
            try: shutil.rmtree(folder)
            except: pass
            self.change.set(0)
            self.prog_text.configure(text="")
            self.progress.pack_forget()
            self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
            self.progress.pack()
            self.progress.start()
            self.ufd_data = threading.Thread(target=lambda: ufed_style_files(self.change, ufed_folder, zip, fname, starttime, self.text))
            self.ufd_data.start()
            self.wait_variable(self.change)
            case_end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            case_backup = create_case_backup(bu_fname=zip_path, bu_ext=".zip", bu_desc= "ALEX Logical+ (UFED-Style) Backup", type="Logical", method="Advanced Logical", bu_hash=f_hash, case_begin=case_begin, case_end=case_end, ufd=ufd_path )
            call_case_json(case_device, case_backup, case_json_name, change=None)
            self.text.configure(text="Advanced Logical Backup complete.")
            self.prog_text.pack_forget()
            self.progress.pack_forget()
            log("UFED-Style Logical+ Backup complete")
            end_record(record, path=os.path.join(ufed_folder, f"{fname}_acquisition_record.json"))
            self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))

    #The output drive is full: show it and return to the menu
    def show_disk_full(self, name):
        self.text.configure(text=f"The output drive is full. {name} stopped.")
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        log(f"{name} stopped: the output drive is full")
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))

    #Show the "PRFS"-Backup screen
    def show_prfs(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="PRFS Backup", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Please choose what Data to include:", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        sysfolders = ["/system/apex/","/system/app/","/system/bin/", "/system/cameradata/", "/system/container/", "/system/etc/",
                      "/system/fake-libs/", "/system/fonts/", "/system/framework/", "/system/hidden/", "/system/lib/", "/system/lib64/",
                      "/system/media/", "/system/product/", "/system/priv-app/", "/system/saiv/", "/system/tts/", "/system/usr/", "/system/vendor/",
                      "/system/xbin/"]
        sysfolders = without_linked_folders(sysfolders)                                                                 #e.g. /etc is a link to /system/etc: the same files must not go into the ZIP twice
        sysfolders.extend(apps_path)
        global data_size
        global total_size
        global bu_pass
        total_size = 1
        data_size = 0
        data_path = "/sdcard/"
        self.change = ctk.IntVar(self, 0)

        self.incl_adb_bu = ctk.StringVar(value="on")
        self.incl_adb_bu_box = ctk.CTkCheckBox(self.dynamic_frame, text="Include the ADB Backup. (May require user interaction)", variable=self.incl_adb_bu, onvalue="on", offvalue="off")
        self.incl_adb_bu_box.pack(anchor="w", padx= 80, pady=4)
        self.incl_sdcard = ctk.StringVar(value="on")
        self.incl_sdcard_box = ctk.CTkCheckBox(self.dynamic_frame, text="Include the \"sdcard\" folder.", variable=self.incl_sdcard, onvalue="on", offvalue="off")
        self.incl_sdcard_box.pack(anchor="w", padx= 80, pady=4)
        self.incl_system = ctk.StringVar(value="on")
        self.incl_system_box = ctk.CTkCheckBox(self.dynamic_frame, text="Include available \"System\" folders", variable=self.incl_system, onvalue="on", offvalue="off")
        self.incl_system_box.pack(anchor="w", padx= 80, pady=4)
        self.incl_cve = ctk.StringVar(value="on")
        self.incl_cve_box = ctk.CTkCheckBox(self.dynamic_frame, text="Try to perform exploits to acquire more Data.", variable=self.incl_cve, onvalue="on", offvalue="off")
        self.incl_cve_box.pack(anchor="w", padx= 80, pady=4)
        self.incl_dbfiles = ctk.StringVar(value="on")
        self.incl_dbfiles_box = ctk.CTkCheckBox(self.dynamic_frame, text="Include recreated Databases from Content Providers.", variable=self.incl_dbfiles, onvalue="on", offvalue="off")
        self.incl_dbfiles_box.pack(anchor="w", padx= 80, pady=4)
        self.incl_logfiles = ctk.StringVar(value="on")
        self.incl_logs_box = ctk.CTkCheckBox(self.dynamic_frame, text="Include Logs and queried Data.", variable=self.incl_logfiles, onvalue="on", offvalue="off")
        self.incl_logs_box.pack(anchor="w", padx= 80, pady=4)
        actions = ctk.CTkFrame(self.dynamic_frame, fg_color="transparent")
        actions.pack(fill="x", padx=80, pady=(25, 0))
        actions.grid_columnconfigure((0, 1), weight=1, uniform="prfs_actions")
        preview_actions = ctk.CTkFrame(actions, fg_color="transparent")
        preview_actions.grid(row=0, column=0, sticky="nsew")
        backup_actions = ctk.CTkFrame(actions, fg_color="transparent")
        backup_actions.grid(row=0, column=1, sticky="nsew")
        self.startb = ctk.CTkButton(backup_actions, text="Start", font=self.stfont, command=lambda: self.change.set(1))
        self.startb.pack(anchor="w", padx=(10, 0), pady=(0, 10))
        self.backb = ctk.CTkButton(backup_actions, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=lambda: self.switch_menu("AcqMenu"))
        self.backb.pack(anchor="w", padx=(10, 0))
        preview_groups = [("/sdcard/", ["/sdcard/"])] + [(path, [path]) for path in sysfolders if path not in apps_path]
        if apps_path:
            preview_groups.append((f"app folders ({len(apps_path)})", list(apps_path)))
        self.previewb = ctk.CTkButton(preview_actions, text='Scope Preview\n(for \"adb pull\")', font=self.stfont, fg_color="#2E2E2E", text_color=self.info_text.cget("text_color"), command=lambda: self.show_scope_preview(preview_groups))
        self.previewb.pack(side="right", fill="y", padx=(0, 10))
        self.wait_variable(self.change)
        self.incl_adb_bu_box.pack_forget()
        self.incl_sdcard_box.pack_forget()
        self.incl_system_box.pack_forget()
        self.incl_cve_box.pack_forget()
        self.incl_dbfiles_box.pack_forget()
        self.incl_logs_box.pack_forget()
        self.startb.pack_forget()
        self.backb.pack_forget()
        self.previewb.pack_forget()
        actions.pack_forget()
        incl_adb_bu = self.incl_adb_bu.get()
        incl_sdcard = self.incl_sdcard.get()
        incl_system = self.incl_system.get()
        incl_cve = self.incl_cve.get()
        incl_dbfiles = self.incl_dbfiles.get()
        incl_logs = self.incl_logfiles.get()
        self.text.configure(height=60)
        self.after(50)

        now = datetime.now()
        case_begin = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        log("Started PRFS Backup.")
        record = start_record("PRFS Backup")

        folder = f'{snr}_prfs_{str(datetime.now().strftime("%Y_%m_%d_%H_%M_%S"))}'
        zip_path = f"{folder}.zip"
        case_json_name = f"{folder}.case.json"
        zip = zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED, compresslevel=1)

        if incl_logs == "on":
            self.prog_text = ctk.CTkLabel(self.dynamic_frame, text=" ", width=585, height=20, font=self.stfont, anchor="w", justify="left")
            self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
            self.prog_text.pack()
            self.progress.pack()
            self.progress.start()
            self.prog_text.pack()
            self.change.set(0)
            # Logcat
            self.text.configure(text="Dumping Logcat Logs.")
            self.prfs_logcat = threading.Thread(target=lambda: dump_logcat(self.change))
            self.prfs_logcat.start()
            self.wait_variable(self.change)
            self.change.set(0)
            self.after(1000)
            # Dumpsys
            self.text.configure(text="Extracting Dumpsys Logs.")
            self.prfs_dumpsys = threading.Thread(target=lambda: dump_dumpsys(self.change))
            self.prfs_dumpsys.start()
            self.wait_variable(self.change)
            d_date = adb_call(device.shell, "date +%s")

        if incl_adb_bu == "on":
            self.change.set(0)
            if incl_logs == "on":
                self.progress.pack_forget()
                self.prog_text.pack_forget()
            self.incl_shared = ctk.StringVar(value="off")
            self.incl_apps = ctk.StringVar(value="on")
            self.incl_system = ctk.StringVar(value="on")
            self.adbu = threading.Thread(target=lambda: self.adb_bu(self.change, incl_shared=self.incl_shared.get(), incl_apps=self.incl_apps.get(), incl_system=self.incl_system.get(), auto_bu=True))
            self.adbu.start()
            self.wait_variable(self.change)
            self.progress.pack_forget()
            self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
            self.progress.pack()
            self.prog_text.configure(text=" ")
            self.text.configure(text="Integrating the Android backup into the ZIP.")
            self.change.set(0)
            self.check_header = threading.Thread(target=lambda: check_bu_pass(bu_file, self.change))
            self.check_header.start()
            self.wait_variable(self.change)
            if self.change.get() == 1:
                bu_pass = None
            elif self.change.get() == 2:
                bu_pass = "12345"                                                                                       #the backup is encrypted: the password ALEX sets or asks the user to enter
            self.prog_text.configure(text="")
            if self.change.get() != 3:
                self.change.set(0)
                self.decrypt_backup = threading.Thread(target=lambda: ab_decrypt.backup_to_zip(bu_file, zip, bu_pass, self.change, self.prog_text, log=log))
                self.decrypt_backup.start()
                self.wait_variable(self.change)
                if self.change.get() == 1:
                    try:
                        os.remove(bu_file)
                    except:
                        pass
                else:
                    log(f"The Android backup was not unpacked completely (wrong password or incomplete backup). It is kept as {bu_file}")    #never delete a backup that is not completely in the ZIP
            else:
                pass

        if incl_sdcard == "on":
            self.change.set(0)
            self.text.configure(text="Preparing Data Extraction ...")
            self.get_dsize = threading.Thread(target=lambda: get_data_size(data_path, self.change))
            self.get_dsize.start()
            self.wait_variable(self.change)

        try: os.mkdir(folder)
        except: pass
        self.change.set(0)
        if incl_logs == "on" or incl_adb_bu == "on":
            self.progress.pack_forget()
            self.prog_text.pack_forget()
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="0%", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0)
        self.progress.set(0)
        self.prog_text.configure(text="0%")
        self.progress.pack()

        # Create a device_info file
        self.change.set(0)
        self.create_info = threading.Thread(target=lambda: save_info_json(zip_path=zip, change=self.change))
        self.create_info.start()
        self.wait_variable(self.change)

        if incl_sdcard == "on":
            self.pull_data = threading.Thread(target=lambda: pull_dir_mod(device.sync, data_path, folder, text=self.text, prog_text=self.prog_text, progress=self.progress, change=self.change, zip=zip, mode="prfs"))
            self.pull_data.start()
            self.wait_variable(self.change)
            if self.change.get() == 3:
                self.show_disk_full("PRFS Backup")
                return
            try: shutil.rmtree(folder)
            except: pass
        if incl_system == "on":
            for sys_folder in sysfolders:
                self.after(10)
                total_size = 1
                data_size = 0
                data_path = sys_folder
                self.change.set(0)
                self.get_dsize = threading.Thread(target=lambda: get_data_size(data_path, self.change))
                self.get_dsize.start()
                self.wait_variable(self.change)
                if total_size > 1:
                    folder = f".temp_folder_{snr}"
                    try: os.mkdir(folder)
                    except: pass
                    self.change.set(0)
                    self.prog_text.configure(text="0%")
                    self.progress.set(0)
                    self.pull_data = threading.Thread(target=lambda: pull_dir_mod(device.sync, data_path, folder, text=self.text, prog_text=self.prog_text, progress=self.progress, change=self.change, zip=zip,mode="prfs"))
                    self.pull_data.start()
                    self.wait_variable(self.change)
                    if self.change.get() == 3:
                        self.show_disk_full("PRFS Backup")
                        return
                    try: shutil.rmtree(folder)
                    except: pass
                else:
                    pass
        zip.close()
        try: shutil.rmtree(folder)
        except: pass

        # Exploiting attempt
        if incl_cve == "on":
            if int(software.split(".")[0]) in range(9,12) or int(software.split(".")[0]) in range(12,16) and self._root_context().patch_before("2024-06-01"):
                self.change.set(0)
                self.prog_text.configure(text="")
                self.progress.pack_forget()
                self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
                self.progress.pack()
                self.progress.start()
                self.pull_zygote = threading.Thread(target=lambda: exploits.cve_2024_31317(device=device, log=log, software=software, all_apps=all_apps, zip_path=zip_path, text=self.text, prog_text=self.prog_text, change=self.change, mode="prfs"))
                self.pull_zygote.start()
                self.wait_variable(self.change)
            else:
                pass
            if int(software.split(".")[0]) in range(12,14) and self._root_context().patch_before("2024-03-01"):
                self.change.set(0)
                self.prog_text.configure(text="")
                self.progress.pack_forget()
                self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
                self.progress.pack()
                self.progress.start()
                self.pull_cve_apps = threading.Thread(target=lambda: exploits.cve_2024_0044(device=device, log=log, zip_path=zip_path, text=self.text, prog_text=self.prog_text, change=self.change, mode="prfs"))
                self.pull_cve_apps.start()
                self.wait_variable(self.change)

        # Database Recreation
        if incl_dbfiles == "on":
            #self.text.configure(text="Trying to recreate Databases.")
            self.change.set(0)
            self.prog_text.configure(text="")
            self.progress.pack_forget()
            self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
            self.progress.pack()
            self.progress.start()
            self.recreate_dbs = threading.Thread(target=lambda: recreate_dbs(change=self.change, text=self.text, zip_path=zip_path))
            self.recreate_dbs.start()
            self.wait_variable(self.change)

        if incl_logs == "on":
            self.prog_text.configure(text="")
            self.progress.pack_forget()
            self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
            self.progress.pack()
            self.progress.start()
            self.change.set(0)
            # Logcat (in Backup)
            self.text.configure(text="Adding Logcat logs to the backup.")
            self.prfs_zip_logcat = threading.Thread(target=lambda: self.zip_prfs_extra(zip_path, "logcat.txt", f"logcat_{snr}.txt", self.change))
            self.prfs_zip_logcat.start()
            self.wait_variable(self.change)
            self.change.set(0)
            self.after(1000)
            # Dumpsys (in Backup)
            self.text.configure(text="Adding Dumpsys logs to the backup.")
            self.prfs_zip_dumpsys = threading.Thread(target=lambda: self.zip_prfs_extra(zip_path, F"dumpsys_{d_date}.txt", f"dumpsys_{snr}.txt", self.change))
            self.prfs_zip_dumpsys.start()
            self.wait_variable(self.change)
            self.change.set(0)
            # App-Opps
            self.text.configure(text="Extracting App-Opps.")
            self.progress.pack_forget()
            self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0)
            self.progress.set(0)
            self.progress.pack()
            self.prfs_dumpsys = threading.Thread(target=lambda: dump_appops(self.change, self.text, self.progress, self.prog_text, jsonout=True))
            self.prfs_dumpsys.start()
            self.wait_variable(self.change)
            self.change.set(0)
            self.text.configure(text="Adding App-Opps to the backup.")
            self.prfs_zip_dumpsys = threading.Thread(target=lambda: self.zip_prfs_extra(zip_path, "app_ops.json", f"{snr}_apps_ops.json", self.change))
            self.prfs_zip_dumpsys.start()
            self.wait_variable(self.change)
            self.change.set(0)
            # Content Provider
            self.text.configure(text="Query Content Provider.")
            self.progress.set(0)
            self.prfs_cp = threading.Thread(target=lambda: query_content(self.change, self.text, self.progress, self.prog_text, json_out=True, zip_path=zip_path))
            self.prfs_cp.start()
            self.wait_variable(self.change)
            self.change.set(0)
        end_record(record, zip_path, "extra/acquisition_record.json")
        case_end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.change = ctk.IntVar(self, 0)
        self.progress.pack_forget()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
        self.progress.pack()
        self.prog_text.configure(text=" ")
        self.text.configure(text="Calculating Zip-Hash. This may take a while.")
        self.zip_ffs_hash = threading.Thread(target=lambda: do_hash_file(self.change, zip_path))
        self.zip_ffs_hash.start()
        self.wait_variable(self.change)
        global f_hash
        print(f_hash)
        case_backup = create_case_backup(bu_fname=zip_path, bu_ext=".zip", bu_desc= "ALEX PRFS Backup", type="Logical", method="Advanced Logical", bu_hash=f_hash, case_begin=case_begin, case_end=case_end)
        call_case_json(case_device, case_backup, case_json_name, change=None)
        self.text.configure(text="Data Extraction complete.")
        log(f"Created Backup: {zip_path}")
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))

    # Inline scope preview: folder sizes and readable files. Read-only on the device.
    def show_scope_preview(self, groups):
        # Keep the PRFS widgets and their variables alive while its wait_variable is active.
        selection = [(widget, widget.pack_info()) for widget in self.dynamic_frame.winfo_children()
                     if widget.winfo_manager() == "pack"]
        for widget, _ in selection:
            widget.pack_forget()
        preview = ctk.CTkFrame(self.dynamic_frame, fg_color="transparent", corner_radius=0)
        preview.pack(fill="both", expand=True)
        stopped = threading.Event()
        preview.bind("<Destroy>", lambda event: stopped.set() if event.widget is preview else None, add="+")

        def back():
            stopped.set()
            preview.destroy()
            for widget, options in selection:
                if widget.winfo_exists():
                    widget.pack(**options)

        ctk.CTkLabel(preview, text="PRFS Scope Preview", height=60, font=("standard", 24)).pack(pady=(20, 10))
        status = ctk.CTkLabel(preview, text="Scanning accessible folders …", font=self.stfont,
                              width=560, height=70, wraplength=560, justify="left")
        status.pack(padx=20, pady=(0, 15))
        content = ctk.CTkFrame(preview, fg_color="transparent", width=560, height=280)
        content.pack(padx=12, pady=10)
        content.pack_propagate(False)
        content.grid_propagate(False)
        chart_frame = ctk.CTkFrame(content, fg_color="#212121", width=260, height=260)
        chart_frame.grid(row=0, column=0, padx=(0, 16))
        chart_frame.grid_propagate(False)
        legend = ctk.CTkFrame(content, fg_color="transparent", width=284, height=280)
        legend.grid(row=0, column=1, sticky="w")
        legend.grid_propagate(False)
        colors = {"sdcard": "#367f46", "system": "#195727", "app folders": "#D4C65A"}
        app_count = sum(len(paths) for label, paths in groups if label.startswith("app folders"))
        display_names = {"app folders": f"app folders ({app_count} {'app' if app_count == 1 else 'apps'})"}
        labels = {}
        for row, (name, color) in enumerate({**colors, "not in scope": "#8c2c27"}.items()):
            ctk.CTkLabel(legend, text="●", text_color=color, font=("standard", 22)).grid(
                row=row, column=0, padx=(0, 10), sticky="n", pady=5)
            labels[name] = ctk.CTkLabel(legend, text=f"{display_names.get(name, name)}: …\n", font=self.stfont,
                                       width=245, height=60, wraplength=245, anchor="w", justify="left")
            labels[name].grid(row=row, column=1, sticky="w", pady=5)
        ctk.CTkButton(preview, text="Back", font=self.stfont, command=back).pack(pady=25)
        lines = queue.Queue()

        def worker():
            results = []
            shell = lambda cmd: adb_call(device.shell, cmd)
            try:
                for label, paths in groups:
                    scans = []
                    for index, path in enumerate(paths, 1):
                        if stopped.is_set():
                            return
                        message = f"Scanning app folders ({index}/{len(paths)})" if label.startswith("app folders") else f"Scanning {path}"
                        lines.put(("status", message))
                        scans.append(scope_preview.scan_folder(shell, path))
                    if label.startswith("app folders"):
                        for scan in scans:
                            if scan["kb"] is None:
                                scan["kb"] = 0
                    result = scope_preview.add_up(label, scans)
                    if label.startswith("app folders"):
                        # These paths name the same shared storage scanned as /sdcard/.
                        sdcard_roots = ("/sdcard", "/storage/emulated/0", "/storage/self/primary",
                                        "/mnt/sdcard", "/data/media/0")
                        overlapping = [scan for path, scan in zip(paths, scans)
                                       if any(path.rstrip("/") == root or path.startswith(root + "/")
                                              for root in sdcard_roots)]
                        result["sdcard_kb"] = scope_preview.add_up("overlap", overlapping)["kb"]
                    results.append(result)
                    category = "sdcard" if label.rstrip("/") == "/sdcard" else (
                        "app folders" if label.startswith("app folders") else "system")
                    lines.put(("result", (category, result)))
                lines.put(("done", None))
                log("Scope preview: " + scope_preview.totals_text(results))
                for result in results:
                    log("Scope preview: " + " ".join(scope_preview.format_row(result).split()))
            except Exception as e:
                lines.put(("error", f"The preview stopped: {type(e).__name__}: {e}"))

        results = {name: [] for name in colors}

        chart = None
        center_label = None

        def render(complete=False):
            nonlocal chart, center_label
            totals = {name: scope_preview.add_up(name, rows) for name, rows in results.items()}
            for name, result in totals.items():
                if not results[name] and not complete:
                    continue
                readable_text = "\n"
                if result["files"] is not None and result["refused"] is not None:
                    readable = max(0, result["files"] - result["refused"])
                    readable_text = f"\n{readable} readable files ({result['refused']} not readable)"
                size = "" if name == "app folders" and result["kb"] == 0 else f": {scope_preview.size_text(result['kb'])}"
                labels[name].configure(text=f"{display_names.get(name, name)}{size}{readable_text}")
            # Keep the initial ring untouched until the entire scan is complete.
            if chart is not None and not complete:
                return
            sdcard_kb = totals["sdcard"]["kb"] or 0
            app_kb = totals["app folders"]["kb"] or 0
            overlap_kb = min(sdcard_kb, app_kb, sum(
                result.get("sdcard_kb") or 0 for result in results["app folders"]))
            # Split shared storage into disjoint sdcard and app segments.
            segment_kb = {"sdcard": sdcard_kb - overlap_kb,
                          "system": totals["system"]["kb"] or 0, "app folders": app_kb}
            listed_kb = sum(segment_kb.values())
            capacity = str(globals().get("data_s", "-")).strip()
            match = re.fullmatch(r"([\d.]+)\s*([KMGTPE]?)(?:i?B)?", capacity, re.IGNORECASE)
            system_kb = totals["system"]["kb"] or 0
            # sdcard and app folders are already included in Data; system is additional.
            data_kb = float(match[1]) * 1024 ** ("KMGTPE".index(match[2].upper()) if match[2] else -1) if match else 0
            if data_kb <= 0:
                # Without Data capacity, retain the listed total as the 100% fallback.
                data_kb = listed_kb - system_kb
            total_kb = data_kb + system_kb
            # A neutral segment also keeps an empty scan safe for CTkPieChart's division.
            values = {name: {"value": kb, "color": colors[name], "text_color": "#00000000"}
                      for name, kb in segment_kb.items() if kb > 0}
            scoped_data_kb = sdcard_kb + app_kb - overlap_kb
            remaining = max(0, data_kb - scoped_data_kb)

            def storage_kb(value):
                parsed = re.fullmatch(r"([\d.]+)\s*([KMGTPE]?)(?:i?B)?", str(value).strip(), re.IGNORECASE)
                if parsed is None:
                    return None
                return float(parsed[1]) * 1024 ** ("KMGTPE".index(parsed[2].upper()) if parsed[2] else -1)

            used_kb = storage_kb(globals().get("used_s", "-"))
            free_kb = storage_kb(globals().get("free", "-"))
            if used_kb is None and free_kb is not None and match:
                used_kb = max(0, data_kb - free_kb)
            not_in_scope_kb = None
            if match and used_kb is not None:
                # Clamp to Data's remaining capacity to tolerate rounded df -h values.
                not_in_scope_kb = min(remaining, max(0, used_kb - scoped_data_kb))
                if not_in_scope_kb:
                    values["not in scope"] = {"value": not_in_scope_kb, "color": "#8c2c27", "text_color": "#00000000"}
                remaining -= not_in_scope_kb
            if complete:
                labels["not in scope"].configure(text=f"not in scope: {scope_preview.size_text(not_in_scope_kb)}\n")
            if remaining or not values:
                values["remaining"] = {"value": remaining or 1, "color": "#3F3F3F", "text_color": "#00000000"}
            if chart is None:
                chart = ctk_pie_chart.CTkPieChart(
                    chart_frame, values={"remaining": {"value": 1, "color": "#3F3F3F"}},
                    radius=260, line_width=25, show_percentages=False)
                chart.place(relx=0.5, rely=0.5, anchor="center")
                center_label = ctk.CTkLabel(chart_frame, text="", font=self.stfont, fg_color="#212121")
                center_label.place(relx=0.5, rely=0.5, anchor="center")
            if complete:
                chart.values = values
                chart.draw_pie_chart()
            center_text = scope_preview.size_text(total_kb) if complete else "…"
            center_label.configure(text=f"100%\n{center_text}")
            note = "" if listed_kb <= total_kb else "\nListed folders exceed data capacity; segments show their relative sizes."
            if complete:
                recommendation = ""
                if whoami == "root":
                    recommendation = "The device is rooted. A physical or FFS backup is recommended."
                elif su_app is not None:
                    recommendation = "The device may be rooted. A physical or FFS backup is recommended."
                else:
                    context = self._root_context()
                    methods, order = root_methods.load_methods()
                    major = context.android_major
                    prfs_exploit = major is not None and (
                        9 <= major < 12
                        or 12 <= major < 16 and context.patch_before("2024-06-01")
                        or 12 <= major < 14 and context.patch_before("2024-03-01"))
                    if prfs_exploit or root_methods.select_method(context, methods, order) is not None:
                        recommendation = ("The device may be vulnerable to an embedded exploit.\n"
                                          "There may be additional files available.")
                if recommendation:
                    note += "\n" + recommendation
                status.configure(text="Scan complete." + ((" Grey: free data capacity." if not_in_scope_kb is not None else " Grey: remaining data capacity.") if remaining else "") + note)

        def poll():
            if stopped.is_set() or not preview.winfo_exists():
                return
            try:
                while True:
                    kind, value = lines.get_nowait()
                    if kind == "result":
                        category, result = value
                        results[category].append(result)
                        render()
                    elif kind == "status":
                        status.configure(text=value)
                    elif kind == "done":
                        render(complete=True)
                        return
                    elif kind == "error":
                        render()
                        status.configure(text=value)
                        return
            except queue.Empty:
                pass
            preview.after(200, poll)

        render()
        threading.Thread(target=worker, daemon=True).start()
        poll()

    def adb_bu(self, change, incl_shared, incl_apps, incl_system, auto_bu=False):
        global bu_file
        try:
            self.startb.pack_forget()
            self.backb.pack_forget()
            self.incl_apps_box.pack_forget()
            self.incl_shared_box.pack_forget()
            self.incl_system_box.pack_forget()
        except:
            pass
        self.text.pack_forget()
        if auto_bu == True:
            self.text.configure(text="The system will attempt to start the backup automatically.\nIf this message is still displayed after 10 seconds,\nclick \"Back up my data.\" If a password is required, enter \"12345\".")
        else:
            self.text = ctk.CTkLabel(self.dynamic_frame, text="Please unlock the device and confirm \"Backup my Data\".", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(pady=25)
        bu_options = " -apk -obb"
        if incl_shared == "on":
            bu_options = bu_options + " -shared"
        else:
            bu_options = bu_options + " -noshared"
        if incl_apps == "on":
            bu_options = bu_options + " -all"
            if incl_system == "on":
                bu_options = bu_options + " -system"
            else:
                bu_options = bu_options + " -nosystem"
        bu_options = bu_options + " -widgets -keyvalue"
        bu_file = f'{snr}_{str(datetime.now().strftime("%Y_%m_%d_%H_%M_%S"))}_backup.ab'
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
        self.progress.pack()
        self.progress.start()
        self.bu_change = ctk.IntVar(self, 0)
        self.call_bu = threading.Thread(target=lambda: self.call_backup(bu_file=bu_file, bu_change=self.bu_change, bu_options=bu_options, auto_bu=auto_bu))
        self.call_bu.start()
        self.wait_variable(self.bu_change)
        if self.bu_change.get() == 1:
            change.set(1)
        else:
            change.set(2)


    def call_backup(self, bu_file, bu_change, bu_options, auto_bu=False):
        def reader(pipe, q):
            current_buffer_size = 1024
            try:
                while True:
                    data = pipe.read(current_buffer_size)
                    if not data:
                        break
                    q.put(data)
                    if current_buffer_size == 1024:
                        current_buffer_size = 65536
            finally:
                q.put(None)

        total = 0

        TIMEOUT = 60
        q = queue.Queue()
        global bu_pass
        try:
            with open(bu_file, "wb") as f:
                proc = Popen(adb_cmd("exec-out", f"bu backup{bu_options}"), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                #stdout=subprocess.PIPE
                t = threading.Thread(target=reader, args=(proc.stdout, q))
                t.daemon = True
                t.start()
                last_data = time.time()
                if auto_bu == True and device_auto != None:
                    output = adb_call(device.shell, "dumpsys trust")
                    bu_pass = "12345"
                    if "deviceLocked=true" in output or "deviceLocked=1" in output:
                        self.text.configure(text="The device is locked. Unlock the device and tap \"Back up my data.\"\nIf a password is required, enter \"12345\".")
                    else:
                        try:
                            time.sleep(3)
                            device_auto(resourceId="com.android.backupconfirm:id/enc_password").set_text(bu_pass)
                            time.sleep(3)
                            bu_button = device_auto(resourceId="com.android.backupconfirm:id/button_allow")
                            if bu_button.exists:
                                bu_button.click()
                        except Exception as e:
                            self.text.configure(text="Unlock the device and tap \"Back up my data.\"\nIf a password is required, enter \"12345\".")
                            log(f"Error with uiautomator: {e}")
                else:
                    pass
                while True:

                    try:
                        chunk = q.get(timeout=1)
                        if chunk is None:
                            break
                        self.text.configure(text="ADB-Backup is running.\nThis may take some time.")
                        f.write(chunk)
                        total += len(chunk)
                        self.prog_text.configure(text=f"{total/1024/1024:.1f} MB written")
                        last_data = time.time()

                    except queue.Empty:
                        if time.time() - last_data > TIMEOUT:
                            proc.kill()
                            raise TimeoutError("ADB backup timed out")

            log(f"Created Backup: {bu_file}")
            bu_change.set(1)
        except Exception as e:
            log(f"Error creating backup: {e}")
            bu_change.set(2)

    def zip_bu(self, zip, text, change):
        text.configure(text="Including the backup to the Zip.")
        try:
            zip.write(bu_file, "backup/backup.ab")
            os.remove(bu_file)
        except:
            pass
        change.set(1)

    def zip_prfs_extra(self, zip_path, zname, extra_file, change):
        try:
            if zip_path != None:
                with zipfile.ZipFile(zip_path, mode="a") as zf:
                    if os.path.exists(extra_file):
                        zf.write(extra_file, f"extra/{zname}")
            os.remove(extra_file)
        except:
            pass
        change.set(1)

    #Show Bugreport-Screen (Dumpsys)
    def show_bugreport(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Collect Bugreport", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Creating a Dumpstate Zip file.", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(pady=15)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
        self.progress.pack()
        self.progress.start()
        self.change = ctk.IntVar(self, 0)
        self.get_bugreport = threading.Thread(target=lambda: dump_bugreport(self.change, self.progress, self.prog_text))
        self.get_bugreport.start()
        self.wait_variable(self.change)
        self.text.configure(text=f"Bugreport saved as: {snr}_dumpstate.zip")
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("LogMenu")).pack(pady=40))

    #Show App-Ops-Screen
    def show_app_ops(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Query App-Ops", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Choose the output format:", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(pady=15)
        self.choose = ctk.BooleanVar(self, False)
        self.txtb = ctk.CTkButton(self.dynamic_frame, text="TXT", font=self.stfont, command=lambda: self.choose.set(False))
        self.txtb.pack(pady=10)
        self.jsonb = ctk.CTkButton(self.dynamic_frame, text="JSON", font=self.stfont, command=lambda: self.choose.set(True))
        self.jsonb.pack(pady=10)
        self.abortb = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=lambda: self.switch_menu("LogMenu"))
        self.abortb.pack(pady=10)
        self.wait_variable(self.choose)
        self.txtb.pack_forget()
        self.jsonb.pack_forget()
        self.abortb.pack_forget()
        self.text.configure(text="Extracting the App Ops.")
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0)
        self.progress.set(0)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="0%", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress.pack()
        self.change = ctk.IntVar(self, 0)
        jsonout = self.choose.get()
        self.get_appops = threading.Thread(target=lambda: dump_appops(self.change, self.text, self.progress, self.prog_text, jsonout=jsonout))
        self.get_appops.start()
        self.wait_variable(self.change)
        if jsonout == True:
            self.text.configure(text=f"App-Ops saved in folder: {snr}_appops")
        else:
            self.text.configure(text=f"App-Ops saved as: {snr}_apps_ops.json")
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("LogMenu")).pack(pady=40))

    ## Ubuntu Touch visible Options ##

    #Show Physical
    def show_physical(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Physical Extraction", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        if ut == True:
            self.text = ctk.CTkLabel(self.dynamic_frame, text=f'Provide the correct \"sudo\" password:\n(Mostly the device passcode)', width=585, height=60, font=self.stfont, anchor="w", justify="left")
        else:
            self.text = ctk.CTkLabel(self.dynamic_frame, text='Starting physical acquisition ...', width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(pady=15)
        self.change = ctk.IntVar(self, 0)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="0%", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0)
        self.progress.set(0)
        self.prog_text.configure(text="0%")
        if aos == True:
            self.aosphysical = threading.Thread(target=lambda: physical(change=self.change, text=self.text, progress=self.progress, prog_text=self.prog_text))
            self.aosphysical.start()
        elif rec_root == True:
            self.recphysical = threading.Thread(target=lambda: physical(change=self.change, text=self.text, progress=self.progress, prog_text=self.prog_text))
            self.recphysical.start()
        elif show_root == True:
            self.livephysical = threading.Thread(target=lambda: physical(change=self.change, text=self.text, progress=self.progress, prog_text=self.prog_text))
            self.livephysical.start()
        else:
            self.passwordbox = ctk.CTkEntry(self.dynamic_frame, width=200, height=20, corner_radius=0, show="*")
            self.passwordbox.bind(sequence="<Return>", command=lambda x: physical(change=self.change, text=self.text, progress=self.progress, prog_text=self.prog_text, pw_box=self.passwordbox, ok_button=self.okb, back_button=self.backb))
            self.passwordbox.pack(pady = 15)
            self.okb = ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: physical(change=self.change, text=self.text, progress=self.progress, prog_text=self.prog_text, pw_box=self.passwordbox, ok_button=self.okb, back_button=self.backb))
            self.okb.pack(pady=15)
            self.backb = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont, fg_color="#8c2c27", text_color="#DCE4EE", command=lambda: self.switch_menu("AcqMenu"))
            self.backb.pack(pady=5)
        self.wait_variable(self.change)
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AcqMenu")).pack(pady=40))

    ## End of UT Options ##

    #Device screenshot
    def screen_device(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Take Screenshots", height=30, width=585, font=("standard",24), justify="left").pack(pady=10)
        self.shotframe = ctk.CTkFrame(self.dynamic_frame, width=380, corner_radius=0, fg_color="transparent")
        self.textframe = ctk.CTkFrame(self.dynamic_frame, width=220, corner_radius=0, fg_color="transparent")
        self.shotframe.pack(side="left", pady=20, padx=(30,0), fill="both", expand=True)
        self.textframe.pack(side="left", pady=20, fill="both", expand=True)
        self.placeholder_image = ctk.CTkImage(dark_image=Image.open(os.path.join(os.path.dirname(__file__), "assets" , "screen_alex.png")), size=(240, 426))
        self.imglabel = ctk.CTkLabel(self.shotframe, image=self.placeholder_image, text=" ", width=240, height=426, font=self.stfont, anchor="w", justify="left")
        self.imglabel.pack()
        try: os.mkdir("screenshots")
        except: pass
        self.shotbutton = ctk.CTkButton(self.textframe, text="Screenshot", font=self.stfont, command=lambda: self.shotthread(self.imglabel, self.namefield))
        self.shotbutton.pack(pady=20, ipadx=0, anchor="w")
        self.abortbutton = ctk.CTkButton(self.textframe, text="Back", font=self.stfont, command=lambda: self.switch_menu("AdvMenu"))
        self.abortbutton.pack(pady=5, ipadx=0, anchor="w")
        family, _, style = self.stfont.create_scaled_tuple(1)
        status_font = (family, self.stfont.cget("size") - 1, *style.split())
        self.namefield = ctk.CTkLabel(self.textframe, text=" ", width=300, height=100, font=status_font, anchor="w", justify="left")
        self.namefield.pack(anchor="w", pady=10)

    def shotthread(self, imglabel, namefield):
        if self.sdb_info is not None:
            self.shotbutton.configure(state="disabled")
            self.abortbutton.configure(state="disabled")
            namefield.configure(text="Taking screenshot. Please wait ...")

            def sdb_shot():
                try:
                    self.shot(imglabel, namefield)
                except Exception as error:
                    log(f"Screenshot failed: {error}")
                    namefield.configure(text=f"Screenshot failed:\n{error}")
                finally:
                    self.shotbutton.configure(state="normal")
                    self.abortbutton.configure(state="normal")

            self.doshot = threading.Thread(target=sdb_shot)
            self.doshot.start()
            return
        self.doshot = threading.Thread(target=lambda: self.shot(self.imglabel, self.namefield))
        self.doshot.start()

    def shot(self, imglabel, namefield):
        case_begin = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        hsize = 426
        shotfail = False
        name = snr + "_" + str(datetime.now().strftime("%m_%d_%Y_%H_%M_%S"))
        filename = name + ".png"
        case_name = name + ".case.json"
        filepath = os.path.join("screenshots", filename)
        case_path = os.path.join("screenshots", case_name)
        shot_device = None
        cleanup_warning = None
        if self.sdb_info is not None:
            entry, fields = self.sdb_info
            cleanup_warning = samsung_sdb.take_screenshot(entry, filepath)
            shotfail = True
            with Image.open(filepath) as image:
                shot = image.copy()
            shot_device = samsung_sdb.case_device_info(entry, fields, snr)
        elif ut == True:
            #shot = ut_app_shot()
            try: shot = shot_ut.shot()
            except: shot = shot_ut.shot_alt()
            png_bytes = BytesIO()
            shot.save(png_bytes, format="PNG")
            png = png_bytes.getvalue()
        elif aos == True:
            shotfail = True
            shot_path = "/home/ceres/alex_shot.png"
            adb_call(device.shell, f"screenshottool {shot_path} 0")
            adb_call(device.sync.pull, shot_path, filepath)
            adb_call(device.shell, f"rm {shot_path}")
            shot = Image.open(filepath)
            png_bytes = BytesIO()
            shot.save(png_bytes, format="PNG")
            png = png_bytes.getvalue()
        else:
            try:
                shot = adb_call(device.screenshot, error_ok=False)
                png_bytes = BytesIO()
                shot.save(png_bytes, format="PNG")
                png = png_bytes.getvalue()
            except:
                shotfail = True
                shot_path = "/sdcard/alex_shot.png"
                adb_call(device.shell, f"screencap {shot_path}")
                adb_call(device.sync.pull, shot_path, filepath)
                adb_call(device.shell, f"rm {shot_path}")
                shot = Image.open(filepath)
                png_bytes = BytesIO()
                shot.save(png_bytes, format="PNG")
                png = png_bytes.getvalue()

        hperc = (hsize/float(shot.size[1]))
        wsize = int((float(shot.size[0])*float(hperc)))
        if wsize > 300:
            wsize = 300
            wperc = (wsize/float(shot.size[0]))
            hsize = int((float(shot.size[1])*float(wperc)))
        screensh = ctk.CTkImage(dark_image=shot, size=(wsize, hsize))
        imglabel.configure(image=screensh)
        if shotfail == False:
            hash_sha256 = hashlib.sha256(png).hexdigest()
        else:
            hash_sha256 = hashlib.sha256(open(filepath, "rb").read()).hexdigest()

        if shotfail == False:
            with open(filepath, "wb") as file:
                file.write(png)
        screenshot_case_json(filepath, hash_sha256, case_path, case_begin, shot_device=shot_device)
        log(f"Created screenshot {filename} with hash {hash_sha256}")
        self.pdf_report(pdf_type="screenshot", shot=filename, sha256=hash_sha256, shot_png=filepath, w=wsize, h=hsize)
        status = f"Screenshot saved as:\n{filename}\nCase JSON saved as:\n{case_name}"
        if cleanup_warning:
            log(cleanup_warning)
            status += f"\n{cleanup_warning}"
        namefield.configure(text=status)

    def chat_shotloop(self):
        try: os.mkdir("screenshots")
        except: pass
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Chat Capture", height=30, width=585, font=("standard",24), justify="left").pack(pady=10)
        self.shotframe = ctk.CTkFrame(self.dynamic_frame, width=400, corner_radius=0, fg_color="transparent")
        self.textframe = ctk.CTkFrame(self.dynamic_frame, width=200, corner_radius=0, fg_color="transparent")
        self.shotframe.pack(side="left", pady=20, padx=30, fill="y", expand=True)
        self.textframe.pack(side="left", pady=20, fill="both", expand=True)
        self.placeholder_image = ctk.CTkImage(dark_image=Image.open(os.path.join(os.path.dirname(__file__), "assets" , "screen_alex.png")), size=(240, 426))
        self.imglabel = ctk.CTkLabel(self.shotframe, image=self.placeholder_image, text=" ", width=240, height=426, font=self.stfont, anchor="w", justify="left")
        self.imglabel.pack()
        self.text = ctk.CTkLabel(self.textframe, text="Open the chat application and the chat\nyou want to capture, enter the name of\nthe chosen chat in the given fields", width=300, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="w")
        self.appbox = ctk.CTkEntry(self.textframe, width=140, height=20, corner_radius=0, placeholder_text="name of the app")
        self.appbox.pack(pady=10, ipadx=0, anchor="w")
        self.chatbox = ctk.CTkEntry(self.textframe, width=140, height=20, corner_radius=0, placeholder_text="name of the chat")
        self.chatbox.pack(pady=10, ipadx=0, anchor="w")
        self.upbutton = ctk.CTkButton(self.textframe, text="↑ Up", font=self.stfont, command=lambda: self.chatshotthread(app_name=self.appbox.get(), chat_name=self.chatbox.get(), direction="up", imglabel=self.imglabel, namefield=self.namefield, text=self.text))
        self.upbutton.pack(pady=10, ipadx=0, anchor="w")
        self.downbutton = ctk.CTkButton(self.textframe, text="↓ Down", font=self.stfont, command=lambda: self.chatshotthread(app_name=self.appbox.get(), chat_name=self.chatbox.get(), direction="down", imglabel=self.imglabel, namefield=self.namefield, text=self.text))
        self.downbutton.pack(pady=10, ipadx=0, anchor="w")
        self.breakbutton = ctk.CTkButton(self.textframe, text="Cancel Loop", fg_color="#8c2c27", text_color="#DCE4EE", font=self.stfont, command=self.breakshotloop)
        self.breakbutton.pack(pady=10, ipadx=0, anchor="w")
        self.abortbutton = ctk.CTkButton(self.textframe, text="Back", font=self.stfont, command=lambda: self.switch_menu("AdvMenu"))
        self.abortbutton.pack(pady=10, ipadx=0, anchor="w")
        self.namefield = ctk.CTkLabel(self.textframe, text=" ", width=300, height=60, font=self.stfont, anchor="w", justify="left")
        self.namefield.pack(anchor="w", pady=5)


    def chatshotthread(self, app_name, chat_name, direction, imglabel, namefield, text):
        ab_count = 0
        sc_count = 0
        abs_count = 0
        self.upbutton.configure(state="disabled")
        self.downbutton.configure(state="disabled")
        self.abortbutton.configure(state="disabled")
        self.stop_event.clear()
        self.doshot = threading.Thread(target=lambda: self.shotloop(app_name, chat_name, ab_count, sc_count, abs_count, direction, imglabel, namefield, text, first=True))
        self.doshot.start()


    def breakshotloop(self):
        self.stop_event.set()

    def shotloop(self, app_name, chat_name, ab_count, sc_count, abs_count, direction, imglabel, namefield, text, png=None, first=False, seen_hashes=None, first_hash=None, w=0, h=0):
        case_begin = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        name = chat_name + "_" + str(datetime.now().strftime("%m_%d_%Y_%H_%M_%S"))
        filename = name + ".png"
        case_name = name + ".case.json"
        filepath = os.path.join("screenshots", app_name, chat_name, filename)
        case_path = os.path.join("screenshots", app_name, chat_name, case_name)
        shotfail = False
        hsize = 426
        if direction == "down":
            swipe_direction = lambda: adb_call(device.swipe, w//2, h//2, w//2, 0, 0.5)
        else:
            swipe_direction = lambda: adb_call(device.swipe, w//2, h//2, w//2, h, 0.5)
        if text != None:
            text.configure(text="Chat capture is running.")
        if first != False:
            try: os.mkdir(os.path.join("screenshots", app_name))
            except: pass
            try: os.mkdir(os.path.join("screenshots", app_name, chat_name))
            except: pass
            seen_hashes = []
            try:
                shot = adb_call(device.screenshot, error_ok=False)
                png_bytes = BytesIO()
                shot.save(png_bytes, format="PNG")
                png = png_bytes.getvalue()
            except:
                shotfail = True
                shot_path = "/sdcard/alex_shot.png"
                adb_call(device.shell, f"screencap {shot_path}")
                adb_call(device.sync.pull, shot_path, filepath)
                adb_call(device.shell, f"rm {shot_path}")
                shot = Image.open(filepath)
                png_bytes = BytesIO()
                shot.save(png_bytes, format="PNG")
                png = png_bytes.getvalue()
            hperc = (hsize/float(shot.size[1]))
            wsize = int((float(shot.size[0])*float(hperc)))
            w = shot.size[0]
            h = shot.size[0]
            if wsize > 300:
                wsize = 300
                wperc = (wsize/float(shot.size[0]))
                hsize = int((float(shot.size[1])*float(wperc)))
            screensh = ctk.CTkImage(dark_image=shot, size=(wsize, hsize))
            imglabel.configure(image=screensh)
            if shotfail == False:
                with open(os.path.join(filepath), "wb") as file:
                    file.write(png)
                hash_sha256 = hashlib.sha256(png).hexdigest()
            else:
                hash_sha256 = hashlib.sha256(open(filepath, "rb").read()).hexdigest()
            screenshot_case_json(filepath, hash_sha256, case_path, case_begin, app_name, chat_name, direction)
            log(f"Created screenshot {filename} with hash {hash_sha256}")
            namefield.configure(text=f"Screenshot saved as:\n{filename}\nCase JSON saved as:\n{case_name}")
            first_hash = imagehash.phash(shot)
            seen_hashes.append(first_hash)
            self.pdf_report(pdf_type="screenshot", shot=filename, sha256=hash_sha256, shot_png=filepath, app_name=app_name, chat_name=chat_name, w=wsize, h=hsize)
            self.shotloop(app_name, chat_name, ab_count, sc_count, abs_count, direction, imglabel, namefield, png=png, text=text, seen_hashes=seen_hashes, first_hash=first_hash, w=w, h=h)
        else:
            while not self.stop_event.is_set():
                if ab_count >= 3 or abs_count >= 6:
                    text.configure(text="Chat loop finished.")
                    self.upbutton.configure(state="enabled")
                    self.downbutton.configure(state="enabled")
                    self.abortbutton.configure(state="enabled")
                    self.stop_event.set()
                    return
                else:
                    prev = png
                    swipe_direction()
                    time.sleep(0.3)
                    try:
                        shot = adb_call(device.screenshot, error_ok=False)
                        png_bytes = BytesIO()
                        shot.save(png_bytes, format="PNG")
                        png = png_bytes.getvalue()
                    except:
                        shotfail = True
                        shot_path = "/sdcard/alex_shot.png"
                        adb_call(device.shell, f"screencap {shot_path}")
                        adb_call(device.sync.pull, shot_path, filepath)
                        adb_call(device.shell, f"rm {shot_path}")
                        shot = Image.open(filepath)
                        png_bytes = BytesIO()
                        shot.save(png_bytes, format="PNG")
                        png = png_bytes.getvalue()
                    l_hash = imagehash.phash(shot)
                    if png != prev:
                        duplicate = any(abs(l_hash - h) <= 3 for h in seen_hashes)
                        if not duplicate:
                            seen_hashes.append(l_hash)
                            hperc = (hsize/float(shot.size[1]))
                            wsize = int((float(shot.size[0])*float(hperc)))
                            if wsize > 300:
                                wsize = 300
                                wperc = (wsize/float(shot.size[0]))
                                hsize = int((float(shot.size[1])*float(wperc)))
                            screensh = ctk.CTkImage(dark_image=shot, size=(wsize, hsize))
                            imglabel.configure(image=screensh)
                            if shotfail == False:
                                with open(os.path.join(filepath), "wb") as file:
                                    file.write(png)
                                hash_sha256 = hashlib.sha256(png).hexdigest()
                            else:
                                hash_sha256 = hashlib.sha256(open(filepath, "rb").read()).hexdigest()
                            screenshot_case_json(filepath, hash_sha256, case_path, case_begin, app_name, chat_name, direction)
                            log(f"Created screenshot {filename} with hash {hash_sha256}")
                            namefield.configure(text=f"Screenshot saved as:\n{filename}\nCase JSON saved as:\n{case_name}")
                            self.pdf_report(pdf_type="screenshot", shot=filename, sha256=hash_sha256, shot_png=filepath, app_name=app_name, chat_name=chat_name, w=wsize, h=hsize)
                            sc_count += 1
                            ab_count = 0
                            abs_count = 0
                        else:
                            abs_count += 1
                            if sc_count > 2:
                                ab_count += 1
                            else:
                                pass
                    else:
                        abs_count += 1
                        if sc_count > 2:
                            ab_count += 1

                    if sc_count > 2 and abs(l_hash - first_hash) <= 2:
                            print("is first")
                            self.breakshotloop()
                    self.shotloop(app_name, chat_name, ab_count, sc_count, abs_count, direction, imglabel, namefield, png=png, text=text, seen_hashes=seen_hashes, first_hash=first_hash, w=w, h=h)
            text.configure(text="Chat loop stopped.")
            self.upbutton.configure(state="enabled")
            self.downbutton.configure(state="enabled")
            self.abortbutton.configure(state="enabled")
            #AccessibilityAudit(lockdown).set_show_visuals(False)
            raise SystemExit
            return("interrupt")

    def show_find_agent(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Identify Agents", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Searching for Agent Apps ...", width=585, height=30, font=self.stfont, anchor="w", justify="left")
        self.change = ctk.IntVar(self, 0)
        self.text.pack(anchor="center", pady=25)
        if platform.uname().system == 'Windows':
            self.app_text = ctk.CTkTextbox(self.dynamic_frame, height=110, width=400, bg_color="#212121", fg_color="#212121", corner_radius=0, font=self.monofont, activate_scrollbars=True)
        elif platform.uname().system == 'Darwin':
            self.app_text = ctk.CTkTextbox(self.dynamic_frame, height=110, width=400, bg_color="#212121", fg_color="#212121", corner_radius=0, font=("Menlo", fsize), activate_scrollbars=True)
        else:
            self.app_text = ctk.CTkTextbox(self.dynamic_frame, height=110, width=400, bg_color="#212121", fg_color="#212121", corner_radius=0, font=("monospace", fsize), activate_scrollbars=True)
        self.app_text.pack()
        find_agent_app = threading.Thread(target=lambda: find_agent(self.change, self.text, self.app_text))
        find_agent_app.start()
        self.wait_variable(self.change)
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AdvMenu")).pack(pady=20))

    #Pull the APK files of the user-installed apps into a ZIP with an inventory
    def show_pull_apks(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Pull APKs", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Reading the list of user-installed apps ...", width=585, height=60, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=25)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="0%", width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0)
        self.progress.set(0)
        self.progress.pack()
        self.change = ctk.IntVar(self, 0)
        result = {}
        threading.Thread(target=lambda: pull_apks(self.change, self.text, self.progress, self.prog_text, result)).start()
        self.wait_variable(self.change)
        self.prog_text.pack_forget()
        self.progress.pack_forget()
        self.text.configure(text=result.get("text", "APK capture failed. See the log."), height=100)
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("AdvMenu")).pack(pady=40))

    def show_pdf_report(self):
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {dir_top}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        ctk.CTkLabel(self.dynamic_frame, text="Generate PDF Report", height=60, width=585, font=("standard",24), justify="left").pack(pady=20)
        self.text = ctk.CTkLabel(self.dynamic_frame, text="Provide the case information:", width=585, height=30, font=self.stfont, anchor="w", justify="left")
        self.change = ctk.IntVar(self, 0)
        self.text.pack(anchor="center", pady=25)

        self.casebox = ctk.CTkEntry(self.dynamic_frame, width=360, height=20, corner_radius=0, placeholder_text="case number")
        self.casebox.pack(pady=5, padx=30)
        self.namebox = ctk.CTkEntry(self.dynamic_frame, width=360, height=20, corner_radius=0, placeholder_text="case name")
        self.namebox.pack(pady=5, padx=30)
        self.evidbox = ctk.CTkEntry(self.dynamic_frame, width=360, height=20, corner_radius=0, placeholder_text="evidence number")
        self.evidbox.pack(pady=5, padx=30)
        self.exambox = ctk.CTkEntry(self.dynamic_frame, width=360, height=20, corner_radius=0, placeholder_text="examiner")
        self.exambox.pack(pady=5, padx=30)
        self.okbutton = ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.change.set(1))
        self.okbutton.pack(pady=30, padx=100)
        global case_number
        global case_name
        global evidence_number
        global examiner
        if case_number != "":
                self.casebox.insert(0, string=case_number)
        else:
            pass
        if case_name != "":
                self.namebox.insert(0, string=case_name)
        else:
            pass
        if evidence_number != "":
                self.evidbox.insert(0, string=evidence_number)
        else:
            pass
        if examiner != "":
                self.exambox.insert(0, string=examiner)
        else:
            pass
        self.wait_variable(self.change)
        self.casebox.pack_forget()
        self.namebox.pack_forget()
        self.evidbox.pack_forget()
        self.exambox.pack_forget()
        self.okbutton.pack_forget()
        self.change.set(0)
        case_number = self.casebox.get()
        case_name = self.namebox.get()
        evidence_number = self.evidbox.get()
        examiner = self.exambox.get()
        pdf_error = None

        def create_pdf():
            nonlocal pdf_error
            try:
                self.pdf_report(case_number, case_name, evidence_number, examiner, change=self.change)
            except Exception as error:
                pdf_error = error
                self.change.set(1)

        start_pdf = threading.Thread(target=create_pdf)
        start_pdf.start()
        self.wait_variable(self.change)
        if pdf_error is None:
            self.text.configure(text="PDF creation complete!", height=60)
        else:
            log(f"PDF creation failed: {pdf_error}")
            self.text.configure(text="Could not create the PDF report. See the log.", height=60)
        self.after(100, lambda: ctk.CTkButton(self.dynamic_frame, text="OK", font=self.stfont, command=lambda: self.switch_menu("ReportMenu")).pack(pady=40))

    #PDF Device Report with pdfme
    def pdf_report(self, case_number="", case_name="", evidence_number="", examiner="", pdf_type="default", shot="none", sha256="none", shot_png="none", app_name=None, chat_name=None, w=None, h=None, change=None,):
        u_grey = [0.970, 0.970, 0.970]
        tizen = self.sdb_info
        app_widths = [3.6, 4.1, 1.5] if tizen else [3.9, 2.8, 2.5]
        app_headers = ("Name", "PKG ID", "Version") if tizen else ("App", "Version", "Source")
        if change != None:
            self.text.configure(text="Creating PDF-Report. Please wait.")
            self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="0%", width=585, height=20, font=self.stfont, anchor="w", justify="left")
            self.prog_text.pack()
            self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0)
            self.progress.set(0)
            self.prog_text.configure(text="0%")
            self.progress.pack()
            apps_info = []
            i = 0
            accounts = []
            account_set = set()
            acc_pattern = re.compile(
                r'Account\s*\{\s*name=([^,}]+)\s*,\s*type=([^}]+)\s*\}'
            )
            packages_unavailable = False
            if tizen:
                try:
                    apps_info = [package[:3] for package in samsung_sdb.list_packages(tizen[0])]
                except (OSError, RuntimeError, subprocess.TimeoutExpired):
                    packages_unavailable = True
                self.prog_text.configure(text="100%")
                self.progress.set(1)
            elif ut == False:
                for line in adb_call(device.shell, "dumpsys account").splitlines():
                    m = acc_pattern.search(line)
                    if m:
                        key = (m.group(1), m.group(2))
                        if key not in account_set:
                            account_set.add(key)
                            accounts.append({
                                "name": key[0][:45],
                                "type": key[1]
                            })

                for d_app in apps:
                    i+=1
                    progr = 100/len(apps)*i
                    app_name = d_app[0][:37]
                    try: app_version = adb_call(device.app_info, d_app[0]).version_name[:28]
                    except: app_version = ""
                    app_installer = "packageinstaller" if "packageinstaller" in d_app[1] else d_app[1][:25]
                    apps_info.append([app_name, app_version, app_installer])
                    self.prog_text.configure(text=f"{int(100/len(apps)*i)}%")
                    self.progress.set(progr/100)
            else:
                apps_info = apps

            accounts_content = []
            if len(accounts) > 0:
                for i, account in enumerate(accounts):
                    row_bg = u_grey if (i % 2) != 0 else "white"

                    accounts_content.append({
                        "keepTogether": True,
                        "widths": [2.2, 2.7],
                        "style": {
                            "s": 9,
                            "border_color": "lightgrey",
                            "margin_bottom": 0
                        },
                        "table": [
                            [
                                {
                                    "style": {"cell_fill": row_bg},
                                    ".": sanitize_for_pdf(account.get("type", ""))
                                },
                                {
                                    "style": {"cell_fill": row_bg},
                                    ".": sanitize_for_pdf(account.get("name", ""))
                                }
                            ]
                        ]
                    })
            else:
                accounts_content = [{".": "None / Service may not be available", "style": {"s": 9}}]

            apps_content = []
            for i, d_app in enumerate(apps_info):
                row_bg = u_grey if (i % 2) != 0 else "white"
                mini_table = {
                    "keepTogether": True,
                    "widths": app_widths,
                    "style": {
                        "s": 9,
                        "border_color": "lightgrey",
                        "margin_bottom": 0
                    },
                    "table": [
                        [
                            {"style": {"cell_fill": row_bg}, ".": sanitize_for_pdf(d_app[0])},
                            {"style": {"cell_fill": row_bg}, ".": sanitize_for_pdf(d_app[1])},
                            {"style": {"cell_fill": row_bg}, ".": sanitize_for_pdf(d_app[2])}
                        ]
                    ]
                }
                apps_content.append(mini_table)
            if packages_unavailable:
                apps_content.append({".": "Application list unavailable", "style": {"s": 9}})
            elif tizen and not apps_info:
                apps_content.append({".": "None", "style": {"s": 9}})


        #background_color = tuple(int(c * 255) for c in u_grey)
        font_size = 64
        font_path = os.path.join(os.path.dirname(__file__),"assets", "report", "texgyreheros-regular.otf")
        font = ImageFont.truetype(font_path, font_size)
        dummy_image = Image.new("RGB", (1, 1))
        draw = ImageDraw.Draw(dummy_image)
        text_width = 2400
        image = Image.new("RGB", (int(text_width), font_size+8), 'white')
        draw = ImageDraw.Draw(image)
        report_name = (tizen[1].get("Name") or "-") if tizen else d_name
        draw.text((0,-16),text=report_name, font=font, fill="black")
        image_stream = BytesIO()
        image.save(image_stream, format="JPEG", quality=95)
        image_stream.seek(0)
        if h == 426:
            lr_width = (1.4 * (185/w))
        else:
            lr_width = 0.5
        if app_name != None:
            app_name = f'{app_name} (Named by examiner)'
        if chat_name != None:
            chat_name = f'{chat_name} (Named by examiner)'

        with tempfile.NamedTemporaryFile(delete=False, suffix='.jpg') as temp_file:
            temp_file.write(image_stream.getvalue())
            temp_image_name = temp_file.name

        dev_name_cell = (
            {".": [{".": report_name}]}
            if report_name.isascii() and report_name.isprintable()
            else {"image": temp_image_name}
            )

        if tizen:
            fields = tizen[1]
            image_name = "tizen_watch.jpg" if (fields.get("Class") or "").casefold() == "wearable" else "tizen_generic.jpg"
            d_image = os.path.join(os.path.dirname(__file__), "assets", "report", image_name)
        elif ut == True:
            d_image = os.path.join(os.path.dirname(__file__), "assets" , "report", "ut_generic.jpg")
        elif aos == True:
            d_image = os.path.join(os.path.dirname(__file__), "assets" , "report", "asteroidos.jpg")
        elif "phone" in d_class:
            d_image = os.path.join(os.path.dirname(__file__), "assets" , "report", "phone.jpg")
        elif "tv" in d_class:
            d_image = os.path.join(os.path.dirname(__file__), "assets" , "report", "tv.jpg")
        elif "tablet" in d_class:
            d_image = os.path.join(os.path.dirname(__file__), "assets" , "report", "tablet.jpg")
        elif d_class == "default" or d_class == "nosdcard" and "android.hardware.telephony" in d_features:
            d_image = os.path.join(os.path.dirname(__file__), "assets" , "report", "phone.jpg")
        elif "watch" in d_class:
            d_image = os.path.join(os.path.dirname(__file__), "assets" , "report", "wearos_round.jpg")
            if "pixel" in model.lower():
                d_image = os.path.join(os.path.dirname(__file__), "assets" , "report", "wearos_pixel.jpg")
        else:
            d_image = os.path.join(os.path.dirname(__file__), "assets" , "report", "generic.jpg")

        if pdf_type == "screenshot":
            report_model = (tizen[1].get("Model") or tizen[0].model) if tizen else full_name
            document = {
                "style": {"margin_bottom": 15, "text_align": "j", "page_size": "a4", "margin": [52, 70]},
                "formats": {
                    "url": {"c": "blue", "u": 1}, "title": {"b": 1, "s": 13}},
                "running_sections": {
                    "header": {
                        "x": "left", "y": 20, "height": "top", "style": {"text_align": "r"}, "content": [{".b": "Device Report - Generated by ALEX"}]},
                    "footer": {
                        "x": "left", "y": 800, "height": "bottom", "style": {"text_align": "c"}, "content": [{".": ["Page ", {"var": "$page"}]}]}
                },
                "sections": [
                    {
                        "style": {"page_numbering_style": "arabic"},
                        "running_sections": ["footer"],
                        "content": [
                            {
                                "widths": [0.8, 0.1, 8.5],
                                "style": {"s": 10, "border_color": "white",},
                                "table": [

                                    [
                                        {"image": os.path.join(os.path.dirname(__file__), "assets" , "report", "report_a.jpg")}, None,
                                        {".": [{".b;s:18": "ALEX Screenshot Report" + "\n"}, f"Created with ALEX {a_version}"]}
                                    ]
                                ]
                            },
                            {".": "Device:", "style": "title", "label": "title2", "outline": {}},
                            {
                                "widths": [1.2, 2.5, 1.8, 2.5],
                                "style": {"s": 10, "border_color": "lightgrey"},
                                "table": [
                                    [{".": [{".b": "Dev-Name:"}]}, {"colspan": 3, **dev_name_cell}, None, None],
                                    [{"style": {"border_color": "white", "cell_fill": u_grey}, ".": [{".b": "Model-Nr:"}]}, {"colspan": 3, "style": {"cell_fill": u_grey}, ".": [{".": report_model}]}, None, None],
                                    [{".": [{".b": "SerialNr:"}]}, {"colspan": 3, ".": [{".": snr}]}, None, None],
                                ]
                            },
                            {".": "Screenshot:", "style": "title", "label": "title2", "outline": {}},
                            {
                                "widths": [1.2, 2.5, 1.8, 2.5],
                                "style": {"s": 10, "border_color": "lightgrey"},
                                "table": [
                                    [{".": [{".b": "Name:"}]}, {"colspan": 3, ".": [{".": shot}]}, None, None],
                                    [{"style": {"border_color": "white", "cell_fill": u_grey}, ".": [{".b": "SHA256:"}]}, {"colspan": 3, "style": {"cell_fill": u_grey}, ".": [{".": sha256}]}, None, None],
                                ]
                            },
                            {
                                "widths": [1.2, 2.5, 1.8, 2.5],
                                "style": {"s": 10, "border_color": "lightgrey"},
                                "table": [
                                    [{".": [{".b": "App:"}]}, {"colspan": 3, ".": [{".": app_name}]}, None, None],
                                    [{"style": {"border_color": "white", "cell_fill": u_grey}, ".": [{".b": "Chat:"}]}, {"colspan": 3, "style": {"cell_fill": u_grey}, ".": [{".": chat_name}]}, None, None],
                                ]
                            } if app_name is not None else "",
                            {
                                "widths": [lr_width, 2, lr_width],
                                "style": {"s": 10, "border_color": "white"},
                                "table": [
                                    [None, {"image": shot_png, "min_height":300}, None],
                                ]

                            },
                            ]
                            },
                            #{".": "", "style": "title", "label": "title0", "outline": {}},
            ]
        }
        else:
            if tizen:
                device_rows = [[{".": [{".b": "Dev-Name:"}]}, {"colspan": 3, **dev_name_cell}, None, None]]
                pairs = [
                    ("Model-Nr", "Model", "Class", "Class"),
                    ("Product", "Product", "IMEI", "IMEI"),
                    ("SoC", "SoC", "WiFi MAC", "Wifi MAC"),
                    ("Software", "Software", "BT MAC", "BT-MAC"),
                    ("Build Nr", "Build-Nr", "Data", "Data"),
                    ("Language", "Language", "Free Space", "Free"),
                    ("Serial Nr", "Serialnr", "Used", "Used"),
                ]
                for i, (left, left_key, right, right_key) in enumerate(pairs):
                    style = {"cell_fill": u_grey} if i % 2 == 0 else {}
                    device_rows.append([
                        {"style": style, ".": [{".b": f"{left}:"}]},
                        {"style": style, ".": sanitize_for_pdf(fields.get(left_key) or "-")},
                        {"style": style, ".": [{".b": f"{right}:"}]},
                        {"style": style, ".": sanitize_for_pdf(fields.get(right_key) or "-")},
                    ])
                tizen_id = fields.get("Tizen-ID")
                device_rows.append([
                    {".": [{".b": "Arch:"}]},
                    {"colspan": 3, ".": sanitize_for_pdf(fields.get("Arch") or "-")}, None, None,
                ])
                device_rows.append([
                    {".": [{".b": "Tizen-ID:"}]},
                    {"colspan": 3, ".": f"{sanitize_for_pdf(tizen_id)} (Base64 encoded SHA-1)" if tizen_id else "-"},
                    None, None,
                ])
                if fields.get("Device UUID"):
                    device_rows.append([
                        {".": [{".b": "Device UUID:"}]},
                        {"colspan": 3, ".": fields["Device UUID"]}, None, None,
                    ])
                report_iccid, report_sim_op, report_imsi, report_number = (
                    sanitize_for_pdf(fields.get(key) or "-") for key in ("ICCID", "PROV", "IMSI", "NMBR")
                )
            else:
                report_iccid, report_sim_op, report_imsi, report_number = iccid, sim_op, imsi, phone_number

            document = {
                "style": {"margin_bottom": 15, "text_align": "j", "page_size": "a4", "margin": [52, 70]},
                "formats": {
                    "url": {"c": "blue", "u": 1}, "title": {"b": 1, "s": 13}},
                "running_sections": {
                    "header": {
                        "x": "left", "y": 20, "height": "top", "style": {"text_align": "r"}, "content": [{".b": "Device Report - Generated by ALEX"}]},
                    "footer": {
                        "x": "left", "y": 800, "height": "bottom", "style": {"text_align": "c"}, "content": [{".": ["Page ", {"var": "$page"}]}]}
                },
                "sections": [
                    {
                        "style": {"page_numbering_style": "arabic"},
                        "running_sections": ["footer"],
                        "content": [

                            {
                                "widths": [0.8, 0.1, 8.5],
                                "style": {"s": 10, "border_color": "white",},
                                "table": [
                                    [
                                        {"image": os.path.join(os.path.dirname(__file__), "assets" , "report", "report_a.jpg")}, None,
                                        {".": [{".b;s:18": "ALEX Device Report" + "\n"}, f"Created with ALEX {a_version}"]}
                                    ]
                                ]
                            },
                            {".": ""},{".": ""},
                            {".": "Case Information:", "style": "title", "label": "title1", "outline": {}},
                            {
                                "widths": [1.8, 0.5, 2.5, 5],
                                "style": {"s": 10, "border_color": "white",},
                                "table": [
                                    [{"rowspan": 4, "image": d_image}, None, {".": [{".b": "Case Number:"}]}, {".": [{".": case_number}]}],
                                    [None, None, {".": [{".b": "Case Name:"}]}, {".": [{".": case_name}]}],
                                    [None, None, {".": [{".b": "Evidence Number:"}]}, {".": [{".": evidence_number}]}],
                                    [None, None, {".": [{".b": "Examiner:"}]}, {".": [{".": examiner}]}]
                                ]
                            },
                            {".": "",},
                            {".": "Device Information:", "style": "title", "label": "title2", "outline": {}},
                            {
                                "widths": [1.2, 2.5, 1.2, 3.1],
                                "style": {"s": 10, "border_color": "lightgrey"},
                                "table": device_rows if tizen else [
                                    [{".": [{".b": "Dev-Name:"}]}, {"colspan": 3, **dev_name_cell}, None, None],
                                    [{"style": {"border_color": "white", "cell_fill": u_grey}, ".": [{".b": "Model-Nr:"}]}, {"colspan": 3, "style": {"cell_fill": u_grey}, ".": [{".": full_name}]}, None, None],
                                    [{".": [{".b": "Product:"}]}, {"colspan": 3, ".": [{".": product}]}, None, None],
                                    [{"style": {"cell_fill": u_grey}, ".": [{".b": "Platform:"}]}, {"style": {"cell_fill": u_grey}, ".": [{".": d_platform}]}, { "style": {"cell_fill": u_grey}, ".": [{".b": "WiFi MAC:"}]}, {"style": {"cell_fill": u_grey}, ".": [{".": w_mac}]}],
                                    [{".": [{".b": "Software:"}]}, {".": [{".": software}]}, {".": [{".b": "BT MAC:"}]}, {".": [{".": b_mac}]}],
                                    [{"style": {"cell_fill": u_grey}, ".": [{".b": "Build Nr:"}]}, {"style": {"cell_fill": u_grey}, ".": [{".": build[:22]}]}, {"style": {"cell_fill": u_grey}, ".": [{".b": "Data:"}]}, {"style": {"cell_fill": u_grey}, ".": [{".": data_s}]}],
                                    [{".": [{".b": "SPL:"}]}, {".": [{".": spl}]}, {".": [{".b": "Free Space:"}]}, {".": [{".": free}]}],
                                    [{"style": {"cell_fill": u_grey}, ".": [{".b": "Language:"}]}, {"style": {"cell_fill": u_grey}, ".": [{".": locale}]}, {"style": {"cell_fill": u_grey}, ".": [{".b": "Used:"}]}, {"style": {"cell_fill": u_grey}, ".": [{".": used_s}]}],
                                    [{".": [{".b": "AD-ID:"}]}, {".": [{".": ad_id}]}, {".": [{".b": "Serial Nr:"}]}, {".": [{".": snr}]}],
                                    [{"style": {"cell_fill": u_grey}, ".": [{".b": "Encryption:"}]}, {"style": {"cell_fill": u_grey}, ".": [{".": f"{crypt_on} {crypt_type}"}]}, {"style": {"cell_fill": u_grey}, ".": [{".b": "IMEI:"}]}, {"style": {"cell_fill": u_grey}, ".": [{".": imei}]}]
                                ]

                            },
                            {".": "",},
                            {
                                ".": "SIM Info:", "style": "title", "label": "title1",
                                "outline": {}
                            },
                            {
                                "widths": [1.5, 2.7, 1.5, 2.5],
                                "style": {"s": 10, "border_color": "lightgrey"},
                                "table": [
                                    [{".": [{".b": "ICCID:"}]}, {".": [{".": report_iccid}]}, {".": [{".b": "Operator:"}]}, {".": [{".": report_sim_op}]}],
                                    [{"style": {"cell_fill": u_grey}, ".": [{".b": "IMSI:"}]}, {"style": {"cell_fill": u_grey}, ".": [{".": report_imsi}]}, { "style": {"cell_fill": u_grey}, ".": [{".b": "Number:"}]}, {"style": {"cell_fill": u_grey}, ".": [{".": report_number}]}],
                                    ]
                            },
                            {".": "",},
                            {
                                ".": "Accounts:", "style": "title", "label": "title1", "outline": {}
                            },
                            *accounts_content,
                            *([{".": ""}] * max(1, 5 - len(accounts))),
                            {".": "", "style": "title", "label": "title0", "outline": {}},

                            {
                                ".": "Applications:", "style": "title", "label": "title1", "outline": {}
                            },

                            {
                                "widths": app_widths,
                                "style": {"s": 9, "border_color": "white", "margin_bottom": 2},
                                "table": [
                                    [{".": [{".b": heading}]} for heading in app_headers]
                                ]
                            },

                            *apps_content,

                            {".": "", "style": "title", "label": "title0", "outline": {}},
                        ]

                    },
                ]
            }
        if pdf_type == "screenshot":
            screen_pdf_path = os.path.splitext(shot_png)[0]+'.pdf'
            with open(screen_pdf_path, 'wb') as f:
                build_pdf(document, f)
        else:
            log("Created PDF Report")
            with open(f'Report_{snr}.pdf', 'wb') as f:
                build_pdf(document, f)
            self.progress.pack_forget()
            self.prog_text.pack_forget()


        if change != None:
            change.set(1)


a_version = 0.8
default_host = "127.0.0.1"
default_port = 5037
# Abort-Helper for the live logcat capture
stop_logcat_event = threading.Event()

def _adb_serve_running():
    s = socket.socket()
    try:
        s.connect(("127.0.0.1", 5037))
        s.close()
        return True
    except OSError:
        return False

def ensure_adb_server(timeout=10):
    if _adb_serve_running():
        return True

    adb_path = shutil.which("adb")
    if not adb_path:
        raise RuntimeError("adb not found.")

    Popen([adb_path, "start-server"],
                     stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL)

    deadline = time.time() + timeout
    while time.time() < deadline:
        if _adb_serve_running():
            return True
        time.sleep(0.5)

def get_adb_version():
    try:
        result = run(["adb", "version"], capture_output=True, text=True,
                     encoding="utf-8", errors="replace",
                     stdin=subprocess.DEVNULL, timeout=5)
        if result.returncode != 0:
            return "not found"
        output = result.stdout + "\n" + result.stderr
        adb_version = re.search(r"^Android Debug Bridge version\s+(\S+)", output, re.MULTILINE)
        if not adb_version:
            return "not found"
        return adb_version.group(1)
    except (OSError, subprocess.TimeoutExpired):
        return "not found"

#Serial given on the command line (--serial / -s): ALEX then only works with this device
def serial_from_argv(argv):
    for i, arg in enumerate(argv):
        if arg in ("-s", "--serial") and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith("--serial="):
            return arg.split("=", 1)[1]
    return None

#All devices the adb server knows (empty if there is no server)
def list_adb_devices(host=None, port=None):
    try:
        ensure_adb_server()
        client = adbutils.AdbClient(host=host or default_host, port=port or default_port)
        return list(adb_call(client.list, extended=True))
    except Exception:
        return []

#The entry of "adb devices" to work with: the wanted serial, or the first device if none is wanted
def pick_device_entry(entries, wanted=None):
    if wanted:
        for entry in entries:
            if entry.serial == wanted:
                return entry
        return None
    if entries:
        return entries[0]
    return None

#True if the adb server lists a device other than the one ALEX works with: the server must then not be restarted or killed
def other_devices_attached():
    try:
        return any(entry.serial != snr_id for entry in adb_call(adb.list, extended=True))
    except Exception:
        return False

#adb command line for the selected device. Without "-s" adb fails as soon as a second device is attached.
def adb_cmd(*args):
    if snr_id:
        return ["adb", "-s", snr_id, *args]
    return ["adb", *args]

def add_space(value: str) -> str:
        if value and value[-1].isalpha():
            return value[:-1] + " " + value[-1]
        return value

def getprop(device, key):
    value = adb_call(device.shell, f"getprop {key}").strip()
    return value if value else "-"

def to_mb(text: str) -> float:
    num_match = re.compile(r"\d+(\.\d+)?")
    m = num_match.search(text)
    if not m:
        return 0.0
    val = float(m.group())
    if "G" in text:
        return val * 1024
    elif "K" in text:
        return val / 1024
    else:
        return val

def unauthorized_device_info(label, identifier):
    return (f"Device is unauthorized ✗\n\n{label:13}\t{identifier}\n\n"
            "   4E 4F 20 41 44 4D 49 54 54 41 4E \n"
            "   43 45 20 45 58 43 45 50 54 20 4F \n"
            "   4E 20 50 41 52 54 59 20 42 55 53 \n"
            "   49 4E 45 53 53 2E")


def get_client(host=default_host, port=default_port, check=False):
    errors = ["not found", "permission denied", "not allowed", "null", "unknown", "does not exist"]
    def smart_title(s: str) -> str:
        def transform_word(word: str) -> str:
            if re.search(r"[A-Za-z]", word) and re.search(r"\d", word):
                return word.upper()
            if "-" in word:
                parts = word.split("-")
                left = parts[0].upper() if len(parts[0]) <= 3 else parts[0].title()
                right = "-".join(
                    p.upper() if re.search(r"\d", p) else p.title()
                    for p in parts[1:]
                )
                return left + "-" + right
            if len(word) <= 3:
                return word.upper()
            return word.title()
        return " ".join(transform_word(w) for w in s.split())

    def load_props():
        result = adb_call(device.shell, "getprop")
        props = {}

        for line in result.splitlines():
            if line.startswith("[") and "]: [" in line:
                key, value = line.split("]: [", 1)
                key = key[1:]
                value = value[:-1]
                props[key] = value
        return props

    def get_prop_fallback(props, *keys):
        for key in keys:
            value = props.get(key)
            if value:
                return value
        return "-"

    no_getprop = "getprop: not found"
    global adb
    global snr_id
    global snr
    global device
    global device_auto
    global device_info
    global state
    global paired
    global apps
    global ut
    global aos
    global selected_serial
    if check == True:
        try:
            connected = adb != None and device != None and any(
                entry.serial == snr_id and entry.state == state
                and entry.state not in ("offline", "unauthorized")
                for entry in adb_call(adb.list, extended=True)
            )
        except Exception:
            connected = False
        if not connected:
            device = None
            state = None
        return adb

    try:
        ensure_adb_server()
        adb = adbutils.AdbClient(host=host, port=port)
    except Exception:
        adb = None

    if adb != None:
        entries = []
        try:
            entries = adb_call(adb.list, extended=True)
            entry = pick_device_entry(entries, fixed_serial or selected_serial)
            if entry is None:
                raise IndexError
            snr_id = entry.serial
            state = entry.state
            device = adb.device(snr_id)
            shot_ut.serial = snr_id
            try:
                device_auto = u2.connect(snr_id)
            except:
                device_auto = None
        except IndexError:
            snr = None
            state = None
            device = None
            if selected_serial is not None:                                                                             #the chosen device is gone: choose again on the next check
                selected_serial = None
        if device == None:
            if not entries:                                                                                             #never restart the server while it serves other devices (a second ALEX may be using it)
                restart_adb()
            device_info = nodevice_text = ("No device detected!\n" +
                    "\n" + '{:13}'.format("Python: ") + "\t" + platform.python_version() +
                    "\n" + '{:13}'.format("adb: ") + "\t" + get_adb_version() +
                    "\n" + '{:13}'.format("adbutils: ") + "\t" + version('adbutils') +
                    "\n" + '{:13}'.format("fastboot: ") + "\t" + fb_found +
                    "\n" + '{:13}'.format("sdb: ") + "\t" + samsung_sdb.get_version() +
                    "\n\n" +
                    "   54 68 65 20 52 6f 61 64 20 67 6f \n" +
                    "   65 73 20 65 76 65 72 20 6f 6e 20 \n" +
                    "   61 6e 64 20 6f 6e 0a 44 6f 77 6e \n" +
                    "   20 66 72 6f 6d 20 74 68 65 20 64 \n" +
                    "   6f 6f 72 20 77 68 65 72 65 20 69 \n" +
                    "   74 20 62 65 67 61 6e 2e 0a 4e 6f \n" +
                    "   77 20 66 61 72 20 61 68 65 61 64 \n" +
                    "   20 74 68 65 20 52 6f 61 64 20 68 \n" +
                    "   61 73 20 67 6f 6e 65 2c 0a 41 6e \n" +
                    "   64 20 49 20 6d 75 73 74 20 66 6f \n" +
                    "   6c 6c 6f 77 2c 20 69 66 20 49 20 \n" +
                    "   63 61 6e 2e")
        elif state == "unauthorized":
            dev_state = "unauthorized ✗"
            device_info = unauthorized_device_info("Serialnr:", snr_id)
        else:
            paired = True
            global whoami
            whoami = adb_call(device.shell, "whoami 2>/dev/null")
            if whoami != "root":
                check_id = adb_call(device.shell, "id")
                if "root" in check_id:
                    whoami = "root"
            osr = adb_call(device.shell, "cat /etc/os-release")
            if whoami == "phablet":
                ut = True
            else:
                ut = False
            if "asteroidos" in osr.lower():
                aos = True
            else:
                aos = False
            global has_exec_out
            has_exec_out = supports_exec_out()
            dev_state = "authorized ✔"
            props = load_props()

            snr = getprop(device, "ro.serialno")
            snr = "generic" if no_getprop in snr else snr

            global brand
            global model
            global sku

            brand = get_prop_fallback(props, "ro.product.vendor.manufacturer", "ro.product.odm.manufacturer", "ro.product.brand").capitalize()
            model = get_prop_fallback(props, "ro.product.odm.marketname", "ro.product.odm.model", "ro.product.model", "ro.product.vendor.model").capitalize()
            sku = get_prop_fallback(props, "ro.boot.hardware.sku")

            global full_name
            full_name = smart_title(f"{brand} {model}" if brand.lower() not in model.lower() else model)
            full_name = "-" if no_getprop in brand else full_name
            global product
            product = get_prop_fallback(props, "ro.product.odm.name", "ro.product.vendor.name", "ro.product.name").capitalize()
            global d_platform
            d_platform = get_prop_fallback(props, "ro.board.platform").upper()
            global software
            software = get_prop_fallback(props, "ro.build.version.release")
            try:
                major_ver = int(software.split(".")[0])
            except:
                major_ver = 4
            global sdk
            sdk = get_prop_fallback(props, "ro.build.version.sdk")
            global build
            build = get_prop_fallback(props, "ro.build.display.id").split(" ")[0]
            build = "-" if "bin/sh" in build else build
            global spl
            spl = get_prop_fallback(props, "ro.build.version.security_patch")
            global abi
            abi = get_prop_fallback(props, "ro.product.cpu.abi")
            global fingerprint
            fingerprint = get_prop_fallback(props, "ro.bootimage.build.fingerprint","ro.build.fingerprint")
            global locale
            locale = get_prop_fallback(props, "persist.sys.locale")
            if locale in [None,"","-"," "]:
                prodlang = get_prop_fallback(props, "ro.product.locale.language")
                prodregi = get_prop_fallback(props, "ro.product.locale.region")
                locale = f"{prodlang or ''}-{prodregi or ''}".strip()
                if locale == "-" and ut == True:
                    locale = adb_call(device.shell, "echo $LANG")
            global imei
            imei = get_prop_fallback(props, 'gsm.baseband.imei').replace("'","")
            if imei == "-":
                if whoami == "phablet":
                    imei_cmd = adb_call(device.shell, 'dbus-send --system --print-reply --dest=org.ofono /ril_0 org.ofono.Modem.GetProperties')
                    match = re.search(r'"(\d{14,17})"', imei_cmd)
                    if match:
                        imei = match.group(1)
                    else:
                        imei = "-"
                else:
                    imei = get_prop_fallback(props, 'ro.gsm.imei').replace("'","")
            if imei == "-":
                imei = get_prop_fallback(props, 'ril.imei').replace("'","")
            if imei == "-":
                try:
                    dump_imei = adb_call(device.shell, "dumpsys iphonesubinfo")
                    match = re.search(r"Device ID\s*=\s*(\d+)", dump_imei)
                    if match:
                        imei = match.group(1)
                    else:
                        imei = "-"
                except:
                    imei = "-"
            if imei == "-":
                if major_ver < 5:
                    pass
                else:

                    try:
                        imei = adb_call(device.shell, "service call iphonesubinfo 1 s16 com.android.shell | cut -c 50-66 | tr -d '.[:space:]'").replace("'","")
                    except:
                        imei = "-"
            if "not found" in imei or "service" in imei or "000000" in imei or imei == "":
                imei = "-"
            global b_mac
            b_mac = adb_call(device.shell, "settings get secure bluetooth_address")
            if b_mac == "":
                b_mac = "-"
            if any(err in b_mac.lower() for err in errors):
                b_mac = "-"
            if b_mac == "-":
                if whoami == "phablet" or aos == True:
                    b_mac = adb_call(device.shell, f"busctl --system get-property org.bluez /org/bluez/hci0 org.bluez.Adapter1 Address | tr -d 's\" '")
            global w_mac
            w_mac = get_prop_fallback(props, "ro.boot.wifimacaddr")
            if w_mac == "-":
                if whoami == "phablet":
                    w_mac = adb_call(device.shell, "cat /sys/class/net/wlan0/address")
                    if "No such file" in w_mac:
                        w_mac = "-"
                    else:
                        w_mac = w_mac.upper()
                else:
                    wifi_dump = adb_call(device.shell, "dumpsys wifi")
                    match1 = re.search(r"wifi_sta_factory_mac_address=([0-9a-fA-F:]{17})", wifi_dump)
                    match2 = re.search(r" MAC:\s*([0-9a-fA-F:]{17})", wifi_dump)
                    if match1:
                        w_mac = match1.group(1).upper()
                    elif match2:
                        w_mac = match2.group(1).upper()
                    else:
                        w_mac = "-"
                    if "00:00:00" in w_mac:
                        w_mac = "-"
                    if w_mac == "-":
                        try:
                            w_mac = adb_call(device.shell, "ip addr show wlan0 | grep 'link/ether' | awk '{print $2}'").upper()
                        except:
                            w_mac = "-"
                    if any(err in w_mac.lower() for err in errors):
                        w_mac = "-"
            if "," in w_mac:
                w_mac = w_mac.split(",")[0]
            global d_name
            d_name = adb_call(device.shell, "settings get global device_name")
            if d_name == "":
                d_name = "-"
                name_s = d_name
            if any(err in d_name.lower() for err in errors):
                d_name = "-"
                name_s = d_name
            if d_name == "-":
                if whoami == "phablet" or aos == True:
                    d_name = adb_call(device.shell, "hostname")
            if len(d_name) > 26:
                wordnames = d_name.split()
                if len(' '.join(wordnames[:-1])) < 27:
                    name_s = ' '.join(wordnames[:-1]) + "\n" + '{:13}'.format(" ") + "\t" + wordnames[-1]
                else:
                    name_s = ' '.join(wordnames[:-2]) + "\n" + '{:13}'.format(" ") + "\t" + ' '.join(wordnames[-2:])
            else:
                name_s = d_name
            global fname_s
            if len(full_name) > 26:
                wordnames = full_name.split()
                if len(' '.join(wordnames[:-1])) < 27:
                    fname_s = (' '.join(wordnames[:-1]) + "\n" + '{:13}'.format(" ") + "\t" + wordnames[-1])
                else:
                    fname_s = (' '.join(wordnames[:-2]) + "\n" + '{:13}'.format(" ") + "\t" + ' '.join(wordnames[-2:]))
            else:
                fname_s = full_name
            global data_s
            global used
            global used_s
            global free
            global use_percent
            old_dev = False
            if aos == True:
                data_dev = ""
            else:
                data_dev =  "data"
            data_df = adb_call(device.shell, f"df -h /{data_dev}")
            if "-h" in data_df.lower():
                old_dev = True
                data_df = adb_call(device.shell, "df /data")
            data_lines = data_df.strip().splitlines()
            if len(data_lines) >= 2 and "can't find mount point" not in data_df:
                data_line = data_lines[1]
                try:
                    parts = re.split(r"\s+", data_line)
                    size, used, avail, use_percent = parts[1:5]
                except:
                    data_line = data_lines[2]
                    parts = re.split(r"\s+", data_line)
                    size, used, avail, use_percent = parts[1:5]
                try:
                    data_s = f"{add_space(size)}B"
                    used_s = f"{add_space(used)}B"
                    free = f"{add_space(avail)}B"
                except:
                    data_s, used_s, free, use_percent = "-", "-", "-", "-"
                try:
                    if isinstance(use_percent, int) or use_percent.isdigit():
                        if int(use_percent) > 100:
                            old_dev = True
                except:
                    pass
                if old_dev == False:
                    try: graph_progress = "" + "▓" * int(26/100*int(use_percent.rstrip("%"))) + "░" * int(26/100*(100-int(use_percent.rstrip("%")))) + ""
                    except: graph_progress = "-"
                else:
                    try:
                        used_g = to_mb(used)
                        free_g = to_mb(avail)
                        use_percent = int(used_g * 100 / (used_g + free_g))
                        graph_progress = "" + "▓" * int(26/100*use_percent) + "░" * int(26/100*(100-use_percent)) + ""
                    except: graph_progress = "-"
            else:
                data_s, used_s, free, use_percent = "-", "-", "-", "-"
                graph_progress = "-"
            global ad_id
            ad_id = adb_call(device.shell, "settings get secure android_id")
            if any(err in ad_id.lower() for err in errors):
                ad_id = "-"
            if ad_id == "":
                ad_id = "-"
            global d_class
            d_class = get_prop_fallback(props, "ro.build.characteristics")
            global d_features
            d_features = adb_call(device.shell, "pm list features")
            global crypt_on
            global crypt_type
            crypt_on = get_prop_fallback(props, "ro.crypto.state")
            crypt_type = get_prop_fallback(props, "ro.crypto.type")
            if crypt_type not in ["", "-"]:
                crypt_type = f"({crypt_type})"
            else:
                crypt_type = ""
            global aapm
            aapm = adb_call(device.shell, "settings get secure advanced_protection_mode")
            if any(err in ad_id.lower() for err in errors):
                aapm = 0
            if aapm == "":
                aapm = 0

            # SIM-Info
            global iccid
            global imsi
            global phone_number
            global sim_op
            iccid = "-"
            imsi = "-"
            phone_number = "-"
            sim_op = "-"
            if major_ver < 5:
                pass
            else:
                try:
                    for i in range(8,16):
                        val = adb_call(device.shell, f"service call iphonesubinfo {i} s16 com.android.shell | cut -c 50-66 | tr -d '.[:space:]'").replace("'","")
                        if re.fullmatch(r'\+?[0-9]+', val):
                            if phone_number == "-" and val.startswith("+"):
                                phone_number = val
                            elif iccid == "-" and val.startswith("89") and len(val) > 17:
                                iccid = val
                            elif imsi == "-" and len(val) in range(13,16):
                                imsi = val
                            elif phone_number == "-" and len(val) in range(3,13):
                                phone_number = val
                            else:
                                pass
                    sim_op = get_prop_fallback(props, "gsm.sim.operator.alpha")
                    if 2 > len(sim_op) or len(sim_op) > 30:
                        sim_op = "-"
                except:
                    pass

            global apps
            global all_apps
            global su_app
            su_app = None
            su_apps = [".supersu", ".magisk", ".su", ".superuser", ".sumanager",
                       ".kinguser", ".kernelsu", ".resukisu", ".apatch", ".sukisu",
                       ".sukisu.ultra", ".ksunext"]

            if whoami != "phablet":
                all_app_query = adb_call(device.shell, "pm list packages")
                all_apps = [line.replace("package:", "") for line in all_app_query.splitlines() if line.strip()]
                app_query = adb_call(device.shell, "pm list packages -3 -i")
                pattern = re.compile(r"package:([^\s]+)\s+installer=([^\s]+)")
                apps = [[pkg, installer] for pkg, installer in pattern.findall(app_query)]

                su_app = next(
                    (pkg for pkg, installer in apps if pkg.endswith(tuple(su_apps))),
                    None
                )

                if su_app:
                    print("Found:", su_app)

            else:
                app_cmd = adb_call(device.shell, "click list")
                apps = []
                for line in app_cmd.splitlines():
                    parts = line.split()
                    if len(parts) >= 2:
                        name = parts[0].strip()
                        app_version = parts[1].strip()
                        apps.append([name, app_version, "click"])

            global apps_path
            apps_path = []
            apps_path_query = adb_call(device.shell, "pm list packages -f -3")
            for line in apps_path_query.splitlines():
                match = re.match(r"package:(.+)/base\.apk=.*", line)
                if match:
                    app_path = match.group(1)
                    apps_path.append(app_path)


            if len(build) > 26:
                build_s = build[:25] + "\n" + '{:13}'.format(" ") + "\t" + build[25:]
            else:
                build_s = build
            global recovery
            global rec_root
            dev_values = [product, d_platform.lower(), software, build_s, spl, locale, imei, ad_id, crypt_on, crypt_type]
            product, d_platform, software, build_s, spl, locale, imei, ad_id, crypt_on, crypt_type = [
                "-" if no_getprop in value else value
                for value in dev_values
            ]
            recovery = False
            rec_root = False
            if state == "recovery":
                recovery = True
                if adb_call(device.shell, "whoami") == "root":
                    rec_root = True
                elif "root" in adb_call(device.shell, "id"):
                    rec_root = True
                device_info = ("Device is in recovery mode" + "\n\n" +
                    '{:13}'.format("Model: ") + "\t" + fname_s +
                    "\n" + '{:13}'.format("Name: ") + "\t" + name_s +
                    "\n" + '{:13}'.format("Product: ") + "\t" + product +
                    "\n" + '{:13}'.format("Platform: ") + "\t" + d_platform +
                    "\n" + '{:13}'.format("Software: ") + "\t" + software +
                    "\n" + '{:13}'.format("Build-Nr: ") + "\t" + build_s +
                    "\n" + '{:13}'.format("SPL: ") + "\t" + spl +
                    "\n" + '{:13}'.format("Language: ") + "\t" + locale +
                    "\n" + '{:13}'.format("Serialnr: ") + "\t" + snr +
                    "\n" + '{:13}'.format("IMEI: ") + "\t" + imei +
                    "\n" + '{:13}'.format("Disk Use: ") + "\t" + graph_progress +
                    "\n" + '{:13}'.format("Data: ") + "\t" + data_s +
                    "\n" + '{:13}'.format("Used: ") + "\t" + used_s +
                    "\n" + '{:13}'.format("Free: ") + "\t" + free +
                    "\n" + '{:13}'.format("Ad-ID: ") + "\t" + ad_id +
                    "\n" + '{:13}'.format("State: ") + "\t" + crypt_on + " " + crypt_type)
            else:
                device_info = ("Device is " + dev_state + "\n\n" +
                        '{:13}'.format("Model: ") + "\t" + fname_s +
                        "\n" + '{:13}'.format("Name: ") + "\t" + name_s +
                        "\n" + '{:13}'.format("Product: ") + "\t" + product +
                        "\n" + '{:13}'.format("Platform: ") + "\t" + d_platform +
                        "\n" + '{:13}'.format("Software: ") + "\t" + software +
                        "\n" + '{:13}'.format("Build-Nr: ") + "\t" + build_s +
                        "\n" + '{:13}'.format("SPL: ") + "\t" + spl +
                        "\n" + '{:13}'.format("ABI: ") + "\t" + abi +
                        "\n" + '{:13}'.format("Language: ") + "\t" + locale +
                        "\n" + '{:13}'.format("Serialnr: ") + "\t" + snr +
                        "\n" + '{:13}'.format("IMEI: ") + "\t" + imei +
                        "\n" + '{:13}'.format("Wifi MAC: ") + "\t" + w_mac +
                        "\n" + '{:13}'.format("BT MAC: ") + "\t" + b_mac +
                        "\n" + '{:13}'.format("Disk Use: ") + "\t" + graph_progress +
                        "\n" + '{:13}'.format("Data: ") + "\t" + data_s +
                        "\n" + '{:13}'.format("Used: ") + "\t" + used_s +
                        "\n" + '{:13}'.format("Free: ") + "\t" + free +
                        "\n" + '{:13}'.format("Ad-ID: ") + "\t" + ad_id +
                        "\n" + '{:13}'.format("State: ") + "\t" + crypt_on + " " + crypt_type)

                if whoami == "root":
                    device_info = device_info + "\n" + '{:13}'.format("root: ") + "\t" + "rooted"
                else:
                    if su_app != None:
                        device_info = device_info + "\n" + '{:13}'.format("root: ") + "\t" + "potentially rooted"

            global case_device

            if "default" in d_class or "nosdcard" in d_class:
                dev_type = "phone"
                if "watch" in d_class:
                    dev_type = "watch"
            else:
                dev_type = d_class
            if ut == True:
                dev_type = "phablet"

            case_device = {
                "deviceType": dev_type,
                "brand": brand,
                "model": model,
                "Software": software,
                "localeLanguage": locale,
                "serialNumber": snr_id,
                "storageCapacity": data_s,
            }
            if imei != "-":
                case_device["IMEI"] = imei
            if w_mac != "-":
                case_device["WifiAddress"] = w_mac
            if b_mac != "-":
                case_device["BluetoothAddress"] = b_mac


    else:
        device = None
        state = None
        device_info = ("ADB not found!\n" +
        "\n" + '{:13}'.format("Python: ") + "\t" + platform.python_version() +
        "\n" + '{:13}'.format("adb: ") + "\t" + get_adb_version() +
        "\n" + '{:13}'.format("adbutils: ") + "\t" + version('adbutils') +
        "\n" + '{:13}'.format("fastboot: ") + "\t" + fb_found +
        "\n" + '{:13}'.format("sdb: ") + "\t" + samsung_sdb.get_version() +
        "\n\n" +
        "   54 68 65 20 52 6f 61 64 20 67 6f \n" +
        "   65 73 20 65 76 65 72 20 6f 6e 20 \n" +
        "   61 6e 64 20 6f 6e 0a 44 6f 77 6e \n" +
        "   20 66 72 6f 6d 20 74 68 65 20 64 \n" +
        "   6f 6f 72 20 77 68 65 72 65 20 69 \n" +
        "   74 20 62 65 67 61 6e 2e 0a 4e 6f \n" +
        "   77 20 66 61 72 20 61 68 65 61 64 \n" +
        "   20 74 68 65 20 52 6f 61 64 20 68 \n" +
        "   61 73 20 67 6f 6e 65 2c 0a 41 6e \n" +
        "   64 20 49 20 6d 75 73 74 20 66 6f \n" +
        "   6c 6c 6f 77 2c 20 69 66 20 49 20 \n" +
        "   63 61 6e 2e")
    return adb

def save_info_json(zip_path, change):
    device_info_alex = [
        {"_comment": f"This data was generated from ADB live commands using ALEX version {a_version}"},
        {"Brand": brand},
        {"Model": model},
        {"Name": product},
        {"Platform": d_platform},
        {"Software": software},
        {"SDK": sdk},
        {"SPL": spl},
        {"Build": build},
        {"Locale": locale},
        {"Serialnumber": snr_id},
        {"IMEI": imei},
        {"WiFi MAC": w_mac},
        {"Bluetooth MAC": b_mac},
        {"Data size": data_s},
        {"Encryption state": crypt_on},
        {"Encryption type": crypt_type}
    ]

    json_data = json.dumps(device_info_alex, ensure_ascii=False, indent=2)

    zip_path.writestr("device_info_alex.json", json_data)
    change.set(1)


def save_info():
    file = open("device_" + snr + ".txt", "w", encoding='utf-8')
    file.write("## DEVICE ##\n\n" + "Model-Nr:   " + full_name + "\nDev-Name:   " + d_name + "\nProduct:    " + product +
        "\nPlatform:   " + d_platform + "\nSoftware:   " + software + "\nBuild-Nr:   " + build + "\nLanguage:   " + locale + "\nSerialnr:   " + snr +
        "\nWifi MAC:   " + w_mac + "\nBT-MAC:     " + b_mac + "\nData:       " + data_s + "\nFree Space: " + free +
        "\nAD-ID :     " + ad_id + "\nIMEI :      " + imei)

    file.write("\n\n## SIM-Info ##\n\nICCID:  " + iccid +
                                    "\nIMSI:   " + imsi +
                                    "\nNMBR:   " + phone_number +
                                    "\nPROV:   " + sim_op)

    #Save user-installed Apps to txt
    try: al = str(len(max([app[0] for app in apps], key=len)))
    except: al = 40
    file.write("\n\n" + "## Installed Apps (by user) ## \n\n")
    if len(apps) > 0:
        if ut == False:
            file.write('{:{l}}'.format("app", l=al) + "\t" + "installer\n")
        else:
            file.write('{:{l}}'.format("app", l=al) + "\t" + "version\n")
    else:
        file.write('None')

    for app in apps:
        file.write("\n" + '{:{l}}'.format(app[0], l=al) + "\t" + app[1])
    file.close()
    log("Saved Device Info")

def dump_logcat(change):
    if int(software.split(".")[0]) < 10:
        logdump = adb_call(device.shell, "logcat -d -b all -v time", stream=True)
    else:
        logdump = adb_call(device.shell, "logcat -d -b all -v epoch", stream=True)
    buffer = b""
    with open(f"logcat_{snr}.txt", "w", encoding='utf-8') as logcfile:
        while True:
            chunk = logdump.read(1024)
            if not chunk:
                break
            buffer += chunk
            while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    logcfile.write(line.decode("utf-8", errors="replace") + "\n")
                    logcfile.flush()
    log("Extracted Logcat")
    change.set(1)

def live_logcat(change, progtext):
    stop_logcat_event.clear()
    if int(software.split(".")[0]) < 10:
        cmd = "logcat -T 1 -b all -v time"
    else:
        cmd = "logcat -T 1 -b all -v epoch"
    logdump = adb_call(device.shell, cmd, stream=True)
    buffer = b""
    i=0
    try:
        with open(f"logcat_live_{snr}.txt", "w", encoding="utf-8") as logcfile:
            while not stop_logcat_event.is_set():
                chunk = logdump.read(256)
                if not chunk:
                    break
                buffer += chunk

                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    i+=1
                    progtext.configure(text=f"{i} entries written.")
                    logcfile.write(
                        line.decode("utf-8", errors="replace") + "\n"
                    )
                    logcfile.flush()
    finally:
        try:
            logdump.close()
        except Exception:
            pass

    log("Captured Live-Logcat")
    change.set(1)

def dump_dumpsys(change):
    sysdump = adb_call(device.shell, "dumpsys", stream=True)
    buffer = b""
    with open(f"dumpsys_{snr}.txt", "w", encoding='utf-8', errors="surrogateescape") as dumpsfile:
        while True:
            chunk = sysdump.read(1024)
            if not chunk:
                break
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                line_str = line.decode("latin1")
                outline = line_str.encode("latin1").decode("utf-8", errors="surrogateescape")
                outline = ''.join(c if c.isprintable() else ' ' for c in outline) + "\n"
                dumpsfile.write(outline)
                dumpsfile.flush()
    log("Extracted Dumpsys")
    change.set(1)

# Actually Dumping the Bugreport
def dump_bugreport(change, progress, prog_text):
    brpath = ""
    output = adb_call(device.shell, "bugreportz -p", stream=True)
    with output:
        f = output.conn.makefile()
        for _ in range(10):
            line = f.readline()
            if line.startswith("BEGIN:"):
                brpath = line.strip().split("BEGIN:")[1]
        f.close()
    try:
        adb_call(device.sync.pull, brpath, f"{snr}_dumpstate.zip")
        log("Extracted Bugreport")
    except:
        log("Error extracting Bugreport")
        pass
    change.set(1)

# Actually Dumping the App Opss
def dump_appops(change, text, progress, prog_text, folder=None, jsonout=False):
    apps_len = len(all_apps)

    AGO_RE = re.compile(
    r"\+"
    r"(?:(\d+)d)?"
    r"(?:(\d+)h)?"
    r"(?:(\d+)ms)?"
    r"(?:(\d+)s)?"
    r"(?:(\d+)m)?"
    r"(?:\s+ago)?"
    )

    RELATIVE_TIME_RE = re.compile(
    r"(?P<key>[A-Za-z]+ime)\s*=\s*(?P<value>\+\S+?\s+ago)",
    re.IGNORECASE
    )

    DURATION_FIELD_RE = re.compile(
    r"(?P<key>duration)\s*=\s*(?P<value>\+\S+)",
    re.IGNORECASE
    )

    APP_OP_RE = re.compile(
    r"(?P<key>[A-Z_]+):\s*(?P<rest>.+)"
    )

    KV_RE = re.compile(
        r"(?P<k>[A-Za-z]+)\s*=\s*(?P<v>[^;]+)"
    )

    #Convert Time to seconds
    def duration_to_seconds(s: str) -> float:
        m = AGO_RE.search(s)
        if not m:
            raise ValueError(f"Unknown format: {s}")

        d, h, ms, s_, m_ = (int(x) if x else 0 for x in m.groups())

        return (
            d * 86400 +
            h * 3600 +
            m_ * 60 +
            s_ +
            ms / 1000
        )
    #Replace the duration with a timestamp
    def replace_relative_times(text: str, d_date: int) -> str:
        def repl(match):
            duration = duration_to_seconds(match.group("value"))
            timestamp = int(d_date - duration)
            return f"{match.group('key')}={timestamp}"

        text = RELATIVE_TIME_RE.sub(repl, text)

        def repl_duration(match):
            seconds = duration_to_seconds(match.group("value"))
            return f"{match.group('key')}={round(seconds)}"

        text = DURATION_FIELD_RE.sub(repl_duration, text)

        return text

    #Create a dict for json
    def parse_app_text(text: str) -> dict:
        result = {}
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            m = APP_OP_RE.search(line)
            if not m:
                continue
            entry_key = m.group("key")
            rest = m.group("rest")
            parts = [p.strip() for p in rest.split(";") if p.strip()]
            mode = parts[0]
            kv_items = []
            for part in parts[1:]:
                kv = KV_RE.match(part)
                if kv:
                    k = kv.group("k")
                    v = kv.group("v")
                    if v.isdigit():
                        v = int(v)
                    kv_items.append({k: v})
            if not kv_items:
                result[entry_key] = mode
            else:
                result[entry_key] = [mode, *kv_items]
        return result
    if jsonout == False:
        if folder == None:
            folder = f"{snr}_appops"
        try: os.mkdir(folder)
        except: pass
    i=0
    ops_dict = {}
    for app in all_apps:
        text.configure(text=f"Extracting the App Ops.\nCurrent package: {app[:56]}")
        i += 1
        current = i/apps_len
        progress.set(current)
        prog_text.configure(text=f"{int(current*100)}%")

        d_date = adb_call(device.shell, "date +%s")
        app_ops_input = adb_call(device.shell, f"appops get {app}")
        try:
            app_ops_unix = replace_relative_times(app_ops_input, int(d_date))
            app_ops = app_ops_unix
        except Exception as e:
            print(e)
            app_ops = app_ops_input
        if platform.uname().system == 'Windows':
                app = re.sub(r"[?%*:|\"<>\x7F\x00-\x1F]", "-", app)
        if "No operations" in app_ops or app_ops == "":
            pass
        else:
            if jsonout == True:
                parsed = parse_app_text(app_ops)
                ops_dict[app] = parsed
            else:
                with open(os.path.join(folder, f"{app}.txt"), "w", encoding="utf-8", errors="ignore") as f:
                    f.write(app_ops)
    if ops_dict != {}:
        with open(f"{snr}_apps_ops.json", "w", encoding="utf-8") as f:
            json.dump(ops_dict, f, indent=2, ensure_ascii=False)
    log("Extracted App Ops")
    change.set(1)


#Query Content Providers (from the dict: content_provider.json)
def query_content(change, text, progress, prog_text, json_out=False, zip_path=None):
    prov_file = os.path.join(os.path.dirname(__file__), "ressources", "content_provider.json")
    with open(prov_file, encoding="utf-8") as f:
        providers = json.load(f)

    queries = []
    for key, value in providers.items():
        queries.append((key, key, key))
        subpaths = value if isinstance(value, list) else [value] if value else []
        for subpath in subpaths:
            queries.append((key, f"{key}/{subpath}", f"{key}_{subpath.replace('/', '_')}"))

    for index, (key, uri, filename) in enumerate(queries, start=1):
        text.configure(text=f"Extracting Data from Content Providers.\nThis may take some time.\nCurrent: {uri}")
        content_out = adb_call(device.shell, f"content query --uri content://{uri}", rstrip=False)
        rows = content_to_json(content_out, uri)
        if not rows:
            log(f"No content output for {uri}")

        if zip_path is not None:
            status = "rows"
            if not rows:
                status = "empty" if content_out.strip() in ("", "No result found.") else "error"
            archive_path = f"extra/content_provider/{key}/{filename}"
            with zipfile.ZipFile(zip_path, mode="a") as zf:
                zf.writestr(f"{archive_path}.txt", content_out)
                zf.writestr(f"{archive_path}.status.json", json.dumps({"uri": f"content://{uri}", "status": status}))
                if json_out and rows:
                    zf.writestr(f"{archive_path}.json", json.dumps(rows, ensure_ascii=False, indent=2))
        elif rows:
            extension = "json" if json_out else "txt"
            content_path = Path(f"content_provider_{snr}/{key}/{filename}.{extension}")
            content_path.parent.mkdir(parents=True, exist_ok=True)
            output = json.dumps(rows, ensure_ascii=False, indent=2) if json_out else content_out
            content_path.write_text(output, encoding="utf-8")

        current = index / len(queries)
        progress.set(current)
        prog_text.configure(text=f"{int(current * 100)}%")

    change.set(1)


def content_to_json(text: str, uri=""):
    # Android prints one line ending per row, in addition to any in the values.
    text = re.sub(r"\r?\n\Z", "", text)
    row_marker = re.compile(r"(?:\A|\r?\n)Row: ([0-9]+) (?=(\w+)=)")
    row_start = row_marker.search(text)
    if row_start is None or row_start[1] != "0":
        return []

    rows = []
    first_column = row_start[2]
    for marker in row_marker.finditer(text, row_start.end()):
        if marker[1] == str(len(rows) + 1) and marker[2] == first_column:
            rows.append(text[row_start.end():marker.start()])
            row_start = marker
    rows.append(text[row_start.end():])

    field = re.compile(r"(?:\A|, )(\w+)=")
    fields = [list(field.finditer(row)) for row in rows]
    if len(rows) > 1:
        common_columns = {match[1] for match in fields[0]}
        for matches in fields[1:]:
            common_columns.intersection_update(match[1] for match in matches)
        # Prefer the row with the fewest apparent delimiters as the column order.
        reference = min(fields, key=len)
        columns = list(dict.fromkeys(match[1] for match in reference if match[1] in common_columns))
    else:
        columns = list(dict.fromkeys(match[1] for match in fields[0]))

    if len(rows) == 1 and uri.split("/", 1)[0] in ("sms", "mms"):
        # For a single messaging row, use the bundled schema after free-text fields.
        provider = uri.split("/", 1)[0]
        table = {"mms/part": "part", "mms/addr": "addr"}.get(uri, "sms" if provider == "sms" else "pdu")
        schema_path = Path(__file__).with_name("ressources") / "mmssms.json"
        with schema_path.open(encoding="utf-8") as f:
            known_columns = json.load(f)[table]
        columns = []
        for match in fields[0]:
            column = match[1]
            if columns and columns[-1] in {"body", "subject", "text", "sub", "retr_txt"} and column not in known_columns:
                continue
            if column not in columns:
                columns.append(column)

    result = []
    for row, matches in zip(rows, fields):
        # Match from the right so a repeated next-column marker can stay in the value.
        remaining = reversed(matches[1:])
        boundaries = []
        for column in reversed(columns[1:]):
            match = next((candidate for candidate in remaining if candidate[1] == column), None)
            if match is None:
                # A marker inferred from free text may appear in a different order.
                boundaries = [candidate for candidate in reversed(matches[1:]) if candidate[1] in columns[1:]]
                break
            boundaries.append(match)

        entry = {}
        previous = matches[0]
        for match in reversed(boundaries):
            value = row[previous.end():match.start()]
            entry[previous[1]] = None if value == "NULL" else value
            previous = match
        value = row[previous.end():]
        entry[previous[1]] = None if value == "NULL" else value
        result.append(entry)
    return result

#Find Forensic Agents
def find_agent(change, text, app_text):
    agent_apps = os.path.join(os.path.dirname(__file__), "ressources" , "agent_apps.json")
    with open(agent_apps, "r", encoding="utf-8") as f:
        agents = json.load(f)
    agent_list = []
    for app in all_apps:
        if app in agents:
            agent_name = agents[app]
            agent_bundle = app
            agent_install = "-"
            try:
                out_dump = adb_call(device.shell, f"dumpsys package {app}")
                for line in out_dump.splitlines():
                    if "firstInstallTime" in line:
                        agent_install = line.split("=", 1)[1].strip()
                        break
            except:
                pass
            agent_list.append([agent_name, agent_bundle, agent_install])
    if agent_list != []:
        outtext = ""
        for agent in agent_list:
            outtext += f"Agent:      {agent[0]}\nPackage:    {agent[1]}\nInstalled:  {agent[2]}\n\n"
        text.configure(text="Agent-App(s) found:")
        app_text.insert("0.0", outtext)
        app_text.configure(state="disabled")
        file = open("agents_" + snr + ".txt", "w", encoding='utf-8')
        file.write("## DEVICE ##\n\n" + "Model-Nr:   " + full_name + "\nDev-Name:   " + d_name + "\nProduct:    " + product +
            "\nPlatform:   " + d_platform + "\nSoftware:   " + software + "\nBuild-Nr:   " + build + "\nLanguage:   " + locale + "\nSerialnr:   " + snr +
            "\nWifi MAC:   " + w_mac + "\nBT-MAC:     " + b_mac + "\nData:       " + data_s + "\nFree Space: " + free +
            "\nAD-ID :     " + ad_id + "\nIMEI :      " + imei)

        file.write("\n\n## AGENTS ##\n\n" + outtext)
    else:
        text.configure(text="No known agent apps found.\n\n" +
                            "Note: This does not mean that no such apps are present on the device.\n" +
                            "If you have identified a previously unknown agent app,\nplease report it back to the project. ")
        app_text.pack_forget()
    change.set(1)


#APK files of the user-installed apps into APKs_<serial>_<time>.zip, with apk_inventory.csv in the ZIP. change: 1 = done, 2 = failed.
def pull_apks(change, text, progress, prog_text, result):
    zip_path = f'APKs_{snr}_{datetime.now().strftime("%Y_%m_%d_%H_%M_%S")}.zip'
    temp_folder = f".temp_apks_{snr}"
    try:
        shell = lambda cmd: adb_call(device.shell, cmd)
        log("Started APK capture (user-installed apps)")
        packages = apk_inventory.read_details(shell, apk_inventory.list_packages(shell))
        text.configure(text=f"Pulling the APK files of {len(packages)} apps.")

        def on_progress(done, total, package):
            progress.set(done / total if total else 1)
            prog_text.configure(text=f"{done} of {total} files   {package[:50]}")

        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED) as zip:
            rows = apk_inventory.pull_apks(lambda src, dst: adb_call(device.sync.pull_file, src, dst), packages, zip, temp_folder, log, on_progress)
            inventory = apk_inventory.inventory_csv(rows)
            zip.writestr("apk_inventory.csv", inventory)
        text.configure(text="Calculating Zip-Hash. This may take a while.")
        with open(zip_path, "rb") as f:
            zip_hash = sha256_file(f)
        summary = apk_inventory.summary(packages, rows)
        log(f"APK capture: {summary}. Inventory SHA256={hashlib.sha256(inventory).hexdigest()}")
        log(f"Created APK archive: {zip_path}, SHA256={zip_hash}")
        result["text"] = f"APK capture complete.\n\n{summary}.\nFilename: {zip_path}\n"
        change.set(1)
    except Exception as e:
        log(f"APK capture failed: {type(e).__name__}: {e}")
        result["text"] = f"APK capture failed: {type(e).__name__}: {e}"
        change.set(2)
    finally:
        try: shutil.rmtree(temp_folder)
        except Exception: pass


# Both GUI acquisition paths use the same binary-safe transfer engine.
def ffs_ui_job(app, output, output_format):
    from alex.ffs import DeviceStream, acquire
    updates = queue.Queue(maxsize=1)
    result = {}
    finished = threading.Event()

    latest = {}

    def publish():
        try:
            updates.get_nowait()
        except queue.Empty:
            pass
        try:
            updates.put_nowait(dict(latest))
        except queue.Full:
            pass

    def progress(total):
        latest['total'] = total
        publish()

    def on_file(path):
        latest['path'] = path
        publish()

    def worker():
        try:
            result['value'] = acquire(output, stream=DeviceStream(
                serial=device.serial, c_su=c_su, mtk_su=mtk_su,
                has_su=devdump.device_has_su(device.serial), has_exec_out=has_exec_out),
                root='/data' if output_format == 'tar' else '/',
                excludes=() if output_format == 'tar' else devdump.DEFAULT_EXCLUDES,
                output_format=output_format, progress=progress, log=log,
                on_file=on_file if output_format == 'zip' else None)
        except Exception as error:
            result['error'] = str(error)
            log('Filesystem acquisition failed: ' + str(error))
        finally:
            finished.set()

    def poll():
        try:
            update = updates.get_nowait()
            if 'total' in update:
                app.prog_text.configure(text=f"{update['total'] / 1024 / 1024:.1f} MB written")
            if 'path' in update:
                path = '/' + update['path'].lstrip('./')
                fpath = f"...{path[-57:]}" if len(path) > 60 else path
                app.text.configure(text="Extracting available files from the device filesystem.\nFile: " + fpath)
        except queue.Empty:
            pass
        if finished.is_set():
            app.change.set(-1 if 'error' in result else 1)
        else:
            app.after(100, poll)

    threading.Thread(target=worker, daemon=True).start()
    app.after(100, poll)
    app.wait_variable(app.change)
    if 'error' in result:
        app.progress.stop()
        app.progress.pack_forget()
        log('Incomplete filesystem output is retained as .partial; no success record was created.')
        ctk.CTkButton(app.dynamic_frame, text="OK", font=app.stfont,
                      command=lambda: app.switch_menu("AcqMenu")).pack(pady=40)
        return False
    return True


def tar_root_ffs(outtar, prog_text=None, change=None):
    from alex.ffs import DeviceStream, acquire
    try:
        result = acquire(outtar, stream=DeviceStream(
            serial=device.serial, c_su=c_su, mtk_su=mtk_su,
            has_su=devdump.device_has_su(device.serial), has_exec_out=has_exec_out), log=log)
    except Exception:
        if change is not None:
            change.set(-1)
        raise
    if change is not None:
        change.set(1)
    return result


#Physical Extraction for Android and Ubuntu Touch
def physical(change, text, progress, prog_text, pw_box=None, ok_button=None, back_button=None):
    parent = progress.master
    global c_su
    global f_hash
    global has_exec_out
    sh = None
    if has_exec_out:
        out_cmd = "exec-out"
    else:
        out_cmd = "shell"
    if ut == True:
        sh_pwd = pw_box.get()
        pw_box.pack_forget()
        ok_button.pack_forget()
        back_button.pack_forget()
    complete = False
    case_backup = None
    now = datetime.now()
    case_begin = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    log("Started physical extraction.")
    record = start_record("Physical Extraction")
    #Find block device
    block = ""
    if show_root == True:
        if dshell is True:
            dev_cmd = adb_call(device.shell, "ls /dev")
        elif device_has_su():
            if c_su:
                dev_cmd = adb_call(device.shell, "su -c 'ls /dev'")
            else:
                dev_cmd = adb_call(device.shell, "echo 'ls /dev' | su")
        elif mtk_su == True:
            dev_cmd = adb_call(device.shell, "/data/local/tmp/mtk-su -c ls /dev")
        else:
            dev_cmd = adb_call(device.shell, "ls /dev")
        amiroot = "root"
    else:
        dev_cmd = adb_call(device.shell, "ls /dev")
    if "mmcblk0" in dev_cmd:
        target = "mmcblk0"
    elif "sda" in dev_cmd:
        target = "sda"
    elif "vda" in dev_cmd:
        target = "vda"
    elif "block" in dev_cmd:
        if show_root == True:
            if dshell is True:
                dev_cmd = adb_call(device.shell, "ls /dev/block")
            elif device_has_su():
                if c_su:
                    dev_cmd = adb_call(device.shell, "su -c 'ls /dev/block'")
                else:
                    dev_cmd = adb_call(device.shell, "echo 'ls /dev/block' | su")
            elif mtk_su == True:
                dev_cmd = adb_call(device.shell, "/data/local/tmp/mtk-su -c ls /dev/block")
            else:
                dev_cmd = adb_call(device.shell, "ls /dev/block")
        else:
            dev_cmd = adb_call(device.shell, "ls /dev/block")
        block = "block/"
    if "mmcblk0" in dev_cmd:
        target = "mmcblk0"
    elif "sda" in dev_cmd:
        target = "sda"
    elif "vda" in dev_cmd:
        target = "vda"
    else:
        target = None
    print(target)
    if target == None:
        if "nanda" in dev_cmd:
            if show_root == True:
                amiroot = "root"
            else:
                amiroot = adb_call(device.shell, "whoami 2>/dev/null")
            case_json_name=f"{snr}_nand.case.json"
            bu_files = []
            bu_sizes = {}
            check_id = adb_call(device.shell, "id")
            nand_target = adb_call(device.shell, "ls /dev/block/")
            targets = nand_target.strip().split()
            full_size = 0
            last_current = 0
            for target in targets:
                if "nand" in target:
                    if show_root == True:
                        if dshell is True:
                            target_size = int(adb_call(device.shell, f"cat /sys/block/{target}/size"))*512
                        elif device_has_su():
                            if c_su:
                                target_size = int(adb_call(device.shell, f"su -c 'cat /sys/block/{target}/size'"))*512
                            else:
                                target_size = int(adb_call(device.shell, f"echo 'cat /sys/block/{target}/size' | su"))*512
                        elif mtk_su == True:
                            target_size = int(adb_call(device.shell, f"/data/local/tmp/mtk-su -c cat /sys/block/{target}/size"))*512
                        else:
                            target_size = int(adb_call(device.shell, f"cat /sys/block/{target}/size"))*512
                    else:
                        target_size = int(adb_call(device.shell, f"cat /sys/block/{target}/size"))*512
                    bu_sizes[target] = target_size
                    full_size += target_size
            for target, size in bu_sizes.items():
                prog_text.pack()
                progress.pack()
                if "root" in check_id:
                    current = last_current
                    out_file = f"{snr}_{target}.bin"
                    try: os.remove(out_file)
                    except: pass
                    device_path = f"/dev/{block + target}"
                    proc = Popen(
                        adb_cmd("pull", device_path, out_file),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL
                    )
                    while proc.poll() is None:
                        if os.path.exists(out_file):
                            current = os.path.getsize(out_file) + last_current
                            perc = (100 / full_size) * current
                            prog_text.configure(text=f"{round(perc)}%")
                            progress.set(perc/100)
                            prog_text.update()
                            progress.update()
                        text.configure(text=f"Physical Backup is running.\nThis may take some time. Current: {device_path}")
                        time.sleep(0.3)
                    last_current += size

                elif amiroot == "root":
                    current = last_current
                    out_file = f"{snr}_{target}.bin"
                    try: os.remove(out_file)
                    except: pass
                    with open(out_file, "wb") as f:
                        device_path = f"/dev/{block + target}"
                        if show_root == True:
                            if device_has_su():
                                if c_su:
                                    cmd = adb_cmd(out_cmd, f"su -c \'cat {device_path} 2>/dev/null\'")
                                else:
                                    cmd = adb_cmd(out_cmd, f"echo \'cat {device_path} 2>/dev/null\' | su")

                            elif mtk_su == True:
                                cmd = adb_cmd("exec-out", f"/data/local/tmp/mtk-su -c cat {device_path} 2>/dev/null")

                            else:
                                cmd = adb_cmd("exec-out", f"cat {device_path} 2>/dev/null")

                        else:
                            cmd = adb_cmd(out_cmd, f"cat {device_path} 2>/dev/null")

                        proc = Popen(
                            cmd,
                            stdout=f,
                            stderr=subprocess.DEVNULL,
                        )
                        while proc.poll() is None:
                            if os.path.exists(out_file):
                                current = os.path.getsize(out_file) + last_current

                                perc = (100 / full_size) * current
                                prog_text.configure(text=f"{round(perc)}%")
                                progress.set(perc/100)
                                prog_text.update()
                                progress.update()

                            text.configure(text=f"Physical Backup is running.\nThis may take some time. Current: {device_path}")
                            time.sleep(0.3)
                    last_current += size

                else:
                    text.configure(text="Permission Error!")
                    log("Permission denied!")
                    change.set(1)
                    return

            case_end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            progress.pack_forget()
            progress = ctk.CTkProgressBar(parent, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
            progress.pack()
            progress.start()
            prog_text.configure(text=" ")
            text.configure(text="Calculating Image-Hash. This may take a while.")
            for target in bu_sizes.keys():
                out_file = f"{snr}_{target}.bin"
                do_hash_file(change=None, filename=out_file, physical=True)
                bu_files.append({"bu_fname": f"{snr}_{target}.bin", "bu_ext": ".bin", "bu_hash": f_hash})
            case_backup = create_multi_file_case_backup(bu_files=bu_files, type="Physical", method="Physical", bu_desc= "ALEX Physical Extraction", case_begin=case_begin, case_end=case_end)
            call_case_json(case_device, case_backup, case_json_name, change=None)
            end_record(record, path=case_json_name.replace(".case.json", "_acquisition_record.json"))
            complete = True
            prog_text.pack_forget()
            progress.pack_forget()
            text.configure(text="Physical Backup complete!")
            log("Physical Backup complete!")

            change.set(1)
            return

        else:
            text.configure(text="Block Device not found!")
            log("No Block Device found")
            change.set(1)
            return
    else:
        if show_root == True:
            if dshell is True:
                size = int(adb_call(device.shell, f"cat /sys/block/{target}/size"))*512
            elif device_has_su():
                if c_su:
                    size = int(adb_call(device.shell, f"su -c 'cat /sys/block/{target}/size'"))*512
                else:
                    size = int(adb_call(device.shell, f"echo 'cat /sys/block/{target}/size' | su"))*512
            elif mtk_su == True:
                size = int(adb_call(device.shell, f"/data/local/tmp/mtk-su -c cat /sys/block/{target}/size"))*512
            else:
                size = int(adb_call(device.shell, f"cat /sys/block/{target}/size"))*512
        else:
            size = int(adb_call(device.shell, f"cat /sys/block/{target}/size"))*512
        if ut == True:
            amiroot = adb_call(device.shell, f"echo {sh_pwd} | sudo -S whoami 2>/dev/null")
        elif aos == True:
            amiroot = adb_call(device.shell, "whoami 2>/dev/null")
        else:
            if show_root == True:
                amiroot = "root"
            else:
                amiroot = adb_call(device.shell, "whoami 2>/dev/null")
        if recovery == True or dshell == True:
            prog_text.pack()
            progress.pack()
            current = 0
            try: os.remove(out_file)
            except: pass
            case_json_name=f"{snr}_{target}.case.json"
            device_path = f"/dev/{block + target}"
            out_file = f"{snr}_{target}.bin"
            if dshell is True:
                with dirty_shell.DirtyShell(["shell", "run-as"], serial=snr_id) as ds:
                    ds.execute(f"setenforce 0")
                    ds.execute(f"chmod 644 {device_path}")
            proc = Popen(
                adb_cmd("pull", device_path, out_file),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            while proc.poll() is None:
                if os.path.exists(out_file):
                    current = os.path.getsize(out_file)

                    perc = (100 / size) * current
                    prog_text.configure(text=f"{round(perc)}%")
                    progress.set(perc/100)
                    prog_text.update()
                    progress.update()

                text.configure(text="Physical Backup is running.\nThis may take some time.")
                time.sleep(0.3)
            case_end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            progress.pack_forget()
            progress = ctk.CTkProgressBar(parent, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
            progress.pack()
            progress.start()
            prog_text.configure(text=" ")
            text.configure(text="Calculating Image-Hash. This may take a while.")
            do_hash_file(change=None, filename=out_file, physical=True)
            case_backup = create_case_backup(bu_fname=out_file, bu_ext=".bin", bu_desc= "ALEX Physical Extraction", type="Physical", method="Physical", bu_hash=f_hash, case_begin=case_begin, case_end=case_end)
            call_case_json(case_device, case_backup, case_json_name, change=None)
            end_record(record, path=case_json_name.replace(".case.json", "_acquisition_record.json"))
            complete = True
            prog_text.pack_forget()
            progress.pack_forget()
            text.configure(text="Physical Backup complete!")
            log("Physical Backup complete!")

        elif amiroot == "root":
            prog_text.pack()
            progress.pack()
            current = 0
            out_file = f"{snr}_{target}.bin"
            try: os.remove(out_file)
            except: pass
            case_json_name=f"{snr}_{target}.case.json"
            device_path = f"/dev/{block + target}"

            with open(out_file, "wb") as f:
                if ut == True:
                    cmd = adb_cmd("exec-out",  f"echo {sh_pwd} | sudo -S cat {device_path} 2>/dev/null")
                else:
                    if show_root == True:
                        if device_has_su():
                            if c_su:
                                print("c_su")
                                cmd = adb_cmd(out_cmd, f"su -c \'cat {device_path} 2>/dev/null\'")
                            else:
                                print("su without c")
                                cmd = adb_cmd(out_cmd, f"echo \'cat {device_path} 2>/dev/null\' | su")

                        elif mtk_su == True:
                            cmd = adb_cmd("exec-out", f"/data/local/tmp/mtk-su -c cat {device_path} 2>/dev/null")

                        else:
                            cmd = adb_cmd("exec-out", f"cat {device_path} 2>/dev/null")

                    else:
                        cmd = adb_cmd(out_cmd, f"cat {device_path} 2>/dev/null")
                proc = Popen(
                    cmd,
                    stdout=f,
                    stderr=subprocess.DEVNULL)
                while proc.poll() is None:
                    if os.path.exists(out_file):
                        current = os.path.getsize(out_file)

                        perc = (100 / size) * current
                        prog_text.configure(text=f"{round(perc)}%")
                        progress.set(perc/100)
                        prog_text.update()
                        progress.update()

                    text.configure(text="Physical Backup is running.\nThis may take some time.")
                    time.sleep(0.3)
            if sh is not None:
                sh.close()

            case_end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            progress.pack_forget()
            progress = ctk.CTkProgressBar(parent, width=585, height=30, corner_radius=0, mode="indeterminate", indeterminate_speed=0.5)
            progress.pack()
            progress.start()
            prog_text.configure(text=" ")
            text.configure(text="Calculating Image-Hash. This may take a while.")
            do_hash_file(change=None, filename=out_file, physical=True)
            case_backup = create_case_backup(bu_fname=out_file, bu_ext=".bin", bu_desc= "ALEX Physical Extraction", type="Physical", method="Physical", bu_hash=f_hash, case_begin=case_begin, case_end=case_end)
            call_case_json(case_device, case_backup, case_json_name, change=None)
            end_record(record, path=case_json_name.replace(".case.json", "_acquisition_record.json"))
            complete = True
            prog_text.pack_forget()
            progress.pack_forget()
            text.configure(text="Physical Backup complete!")
            log("Physical Backup complete!")
        else:
            text.configure(text="Wrong password! Try again.")
            log("Wrong password")

        change.set(1)
        return

#Helper functions for DB Recreation
def create_table(cur, name, columns):
    col_def = ", ".join([f'"{col}" TEXT' for col in columns])
    cur.execute(f"DROP TABLE IF EXISTS {name};")
    cur.execute(f"CREATE TABLE {name} ({col_def});")

def insert_data(cur, table_name, schema_defaults, data_rows):
    columns = list(schema_defaults.keys())
    placeholders = ", ".join(["?"] * len(columns))
    sql = f"INSERT INTO {table_name} ({', '.join(columns)}) VALUES ({placeholders})"

    for row in data_rows:
        if not row:
            continue
        values = []
        for col in columns:
            if col in row:
                values.append(row[col])
            elif col in schema_defaults:
                values.append(schema_defaults[col])
            else:
                values.append(None)
        cur.execute(sql, values)

#Recreate Device Databases
def recreate_dbs(change, text, zip_path=None):
    try:
        with zipfile.ZipFile(zip_path, "a", compression=zipfile.ZIP_STORED) as zf:
            existing_files = set(zf.namelist())
    except:
        existing_files = []

    #SMS/MMS
    mmssms_db = "mmssms.db"
    if "dump/data/data/com.android.providers.telephony/databases/mmssms.db" not in existing_files:
        text.configure(text="Attempt to recreate the mmssms.db database.")
        try: os.remove(mmssms_db)
        except: pass
        try:
            sms_data = adb_call(device.shell, "content query --uri content://sms", rstrip=False)
            sms_json = content_to_json(sms_data, "sms")
        except:
            sms_json = []
        try:
            pdu_data = adb_call(device.shell, "content query --uri content://mms", rstrip=False)
            pdu_json = content_to_json(pdu_data, "mms")
        except:
            pdu_json = []
        try:
            addr_data = adb_call(device.shell, "content query --uri content://mms/addr", rstrip=False)
            addr_json = content_to_json(addr_data, "mms/addr")
        except:
            addr_json = []
        try:
            part_data = adb_call(device.shell, "content query --uri content://mms/part", rstrip=False)
            part_json = content_to_json(part_data, "mms/part")
        except:
            part_json = []

        mmssms_schema = os.path.join(os.path.dirname(__file__), "ressources" , "mmssms.json")
        with open(mmssms_schema, "r", encoding="utf-8") as f:
            schema = json.load(f)
        addr_defaults = schema["addr"]
        part_defaults = schema["part"]
        pdu_defaults = schema["pdu"]
        sms_defaults = schema["sms"]
        tables_map = {
            "addr": (addr_defaults, addr_json),
            "part": (part_defaults, part_json),
            "pdu": (pdu_defaults, pdu_json),
            "sms": (sms_defaults, sms_json)
        }
        conn = sqlite3.connect(mmssms_db)
        cur = conn.cursor()

        for table_name, (table_defaults, table_data) in tables_map.items():
            schema_columns = list(table_defaults.keys())
            extra_columns = []
            for row in table_data:
                for key in row.keys():
                    if key not in schema_columns and key not in extra_columns:
                        extra_columns.append(key)
            columns = schema_columns + extra_columns
            cur.execute(f"DROP TABLE IF EXISTS {table_name}")
            create_table(cur, table_name, columns)
            insert_data(cur, table_name, table_defaults, table_data)
        conn.commit()
        conn.close()
        log("Recreated mmssms.db (partial)")
    else:
        log("mmssms.db already in Backup - skipped")

    #CallLog
    call_db = "calllog.db"
    if "dump/data/data/com.android.providers.contacts/databases/calllog.db" not in existing_files:
        text.configure(text="Attempt to recreate the calllog.db database.")
        try: os.remove(call_db)
        except: pass
        try:
            call_data = adb_call(device.shell, "content query --uri content://call_log/calls", rstrip=False)
            call_json = content_to_json(call_data, "call_log/calls")
        except:
            call_json = []
        call_schema = os.path.join(os.path.dirname(__file__), "ressources" , "calllog.json")
        with open(call_schema, "r", encoding="utf-8") as f:
            schema = json.load(f)
        calls_defaults = schema["calls"]
        conn = sqlite3.connect(call_db)
        cur = conn.cursor()

        schema_columns = list(calls_defaults.keys())
        extra_columns = []
        for row in call_json:
            for key in row.keys():
                if key not in schema_columns and key not in extra_columns:
                    extra_columns.append(key)
        columns = schema_columns + extra_columns
        create_table(cur, "calls", columns)
        insert_data(cur, "calls", calls_defaults, call_json)
        conn.commit()
        conn.close()
        log("Recreated calllog.db (partial)")
    else:
        log("calllog.db already in Backup - skipped")

    #CONTACTS
    contact_db = "contacts2.db"
    if "dump/data/data/com.android.providers.contacts/databases/contacts2.db" not in existing_files:
        text.configure(text="Attempt to recreate the contacts2.db database.")
        try: os.remove(contact_db)
        except: pass
        try:
            contact_contacts = adb_call(device.shell, "content query --uri content://com.android.contacts/contacts", rstrip=False)
            contact_contacts_json = content_to_json(contact_contacts, "com.android.contacts/contacts")
        except:
            contact_contacts_json = []
        try:
            contact_data = adb_call(device.shell, "content query --uri content://com.android.contacts/data", rstrip=False)
            contact_data_json = content_to_json(contact_data, "com.android.contacts/data")
            unique_mimetypes = {}
            next_id = 1
            for entry in contact_data_json:
                mime = entry.get("mimetype")
                if mime is None:
                    continue
                if mime not in unique_mimetypes:
                    unique_mimetypes[mime] = next_id
                    next_id += 1
                entry["mimetype_id"] = unique_mimetypes[mime]
            mimetype_json = [{"_id": id_, "mimetype": mime} for mime, id_ in unique_mimetypes.items()]
        except:
            contact_data_json = []
            mimetype_json = []
        try:
            contact_raw_contacts_data = adb_call(device.shell, "content query --uri content://com.android.contacts/raw_contacts", rstrip=False)
            contact_raw_contacts_json = content_to_json(contact_raw_contacts_data, "com.android.contacts/raw_contacts")
        except:
            contact_raw_contacts_json = []
        try:
            contact_settings_data = adb_call(device.shell, "content query --uri content://com.android.contacts/settings", rstrip=False)
            contact_settings_json = content_to_json(contact_settings_data, "com.android.contacts/settings")
        except:
            contact_settings_json = []
        contact_schema = os.path.join(os.path.dirname(__file__), "ressources" , "contacts2.json")
        with open(contact_schema, "r", encoding="utf-8") as f:
            schema = json.load(f)
        contacts_defaults = schema["contacts"]
        data_defaults = schema["data"]
        mimetype_defaults = schema["mimetypes"]
        raw_contacts_defaults = schema["raw_contacts"]
        tables_map = {
            "contacts": (contacts_defaults, contact_contacts_json),
            "data": (data_defaults, contact_data_json),
            "mimetypes": (mimetype_defaults, mimetype_json),
            "raw_contacts": (raw_contacts_defaults, contact_raw_contacts_json)
        }
        conn = sqlite3.connect(contact_db)
        cur = conn.cursor()
        for table_name, (table_defaults, table_data) in tables_map.items():
            schema_columns = list(table_defaults.keys())
            columns = schema_columns
            cur.execute(f"DROP TABLE IF EXISTS {table_name}")
            create_table(cur, table_name, columns)
            insert_data(cur, table_name, table_defaults, table_data)
        conn.commit()
        conn.close()
        log("Recreated contacts2.db (partial)")
    else:
        log("contacts2.db already in Backup - skipped")

    #Calendar
    calendar_db = "calendar.db"
    if "dump/data/data/com.android.providers.calendar/databases/calendar.db" not in existing_files:
        text.configure(text="Attempt to recreate the calendar.db database.")
        try: os.remove(calendar_db)
        except: pass
        try:
            colors_data = adb_call(device.shell, "content query --uri content://com.android.calendar/colors", rstrip=False)
            colors_json = content_to_json(colors_data, "com.android.calendar/colors")
        except:
            colors_json = []
        try:
            calendars_data = adb_call(device.shell, "content query --uri content://com.android.calendar/calendars", rstrip=False)
            calendars_json = content_to_json(calendars_data, "com.android.calendar/calendars")
        except:
            calendars_json = []
        try:
            event_data = adb_call(device.shell, "content query --uri content://com.android.calendar/event_entities", rstrip=False)
            event_json = content_to_json(event_data, "com.android.calendar/event_entities")
        except:
            event_json = []
        try:
            extended_data = adb_call(device.shell, "content query --uri content://com.android.calendar/extendedproperties", rstrip=False)
            extended_json = content_to_json(extended_data, "com.android.calendar/extendedproperties")
        except:
            extended_json = []
        try:
            reminders_data = adb_call(device.shell, "content query --uri content://com.android.calendar/reminders", rstrip=False)
            reminders_json = content_to_json(reminders_data, "com.android.calendar/reminders")
        except:
            reminders_json = []
        try:
            syncstate_data = adb_call(device.shell, "content query --uri content://com.android.calendar/syncstate", rstrip=False)
            syncstate_json = content_to_json(syncstate_data, "com.android.calendar/syncstate")
        except:
            syncstate_json = []

        calendar_schema = os.path.join(os.path.dirname(__file__), "ressources" , "calendar.json")
        with open(calendar_schema, "r", encoding="utf-8") as f:
            schema = json.load(f)
        calendar_defaults = schema["Calendars"]
        color_defaults = schema["Colors"]
        event_defaults = schema["Events"]
        extended_defaults = schema["ExtendedProperties"]
        reminders_defaults = schema["Reminders"]
        sync_defaults = schema["_sync_state"]
        tables_map = {
            "Calendars": (calendar_defaults, calendars_json),
            "Colors": (color_defaults, colors_json),
            "Events": (event_defaults, event_json),
            "ExtendedProperties": (extended_defaults, extended_json),
            "Reminders": (reminders_defaults, reminders_json),
            "_sync_state": (sync_defaults, syncstate_json)
        }
        conn = sqlite3.connect(calendar_db)
        cur = conn.cursor()
        for table_name, (table_defaults, table_data) in tables_map.items():
            schema_columns = list(table_defaults.keys())
            columns = schema_columns
            cur.execute(f"DROP TABLE IF EXISTS {table_name}")
            create_table(cur, table_name, columns)
            insert_data(cur, table_name, table_defaults, table_data)
        conn.commit()
        conn.close()
        log("Recreated calendar.db (partial)")
    else:
        log("calendar.db already in Backup - skipped")

    #packages.list
    packages_list = "packages.list"
    if "dump/data/system/packages.list" not in existing_files:
        text.configure(text="Attempt to recreate the packages.list")
        try: os.remove(packages_list)
        except: pass
        with open(packages_list, "w", encoding="utf-8") as pl:
            for app in all_apps:
                text.configure(text=f"Attempt to recreate the packages.list\nCurrent package: {app[:56]}")
                a_class = adb_call(device.shell, f"pm path {app}")
                if "priv-app" in a_class:
                    pack_class = "platform:privapp"
                elif "vendor" in a_class:
                    pack_class = "platform:vendor"
                else:
                    pack_class = "default"
                dumpsys = adb_call(device.shell, f"dumpsys package {app}")
                app_dir = re.search(r"dataDir=([^\s]+)", dumpsys)
                app_uid = re.search(r"\buid=(\d+)", dumpsys)
                app_tar = re.search(r"targetSdk=(\d+)", dumpsys)
                gids_matches = re.findall(r"gids=\[([^\]]*)\]", dumpsys)
                gids = []
                baseapk_match = re.search(r"base\.apk\s*-\s*(\d+)", dumpsys)
                baseapk_value = baseapk_match.group(1) if baseapk_match else 0
                for match in gids_matches:
                    gids += [g.strip() for g in match.split(',') if g.strip()]
                app_gids = sorted(set(gids), key=int) if gids else None
                gid_str = ",".join(gids) if gids else "none"
                try:
                    pl.write(f"{app} {app_uid.group(1) if app_uid else 0} 0 {app_dir.group(1) if app_dir else 'none'} {pack_class}:targetSdkVersion={app_tar.group(1) if pack_class else 0} {gid_str} 0 {baseapk_value}\n")
                except AttributeError:
                    pass
        log("Recreated packages.list")
    else:
        log("packages.list already in Backup - skipped")

    if zip_path != None:
        with zipfile.ZipFile(zip_path, mode="a") as zf:
            if os.path.exists(mmssms_db):
                fname =  "dump/data/data/com.android.providers.telephony/databases/mmssms.db"
                if fname not in zf.namelist():
                    zf.write(mmssms_db, fname)
            if os.path.exists(call_db):
                fname = "dump/data/data/com.android.providers.contacts/databases/calllog.db"
                if fname not in zf.namelist():
                    zf.write(call_db, fname)
            if os.path.exists(contact_db):
                fname = "dump/data/data/com.android.providers.contacts/databases/contacts2.db"
                if fname not in zf.namelist():
                    zf.write(contact_db, fname)
            if os.path.exists(calendar_db):
                fname = "dump/data/data/com.android.providers.calendar/databases/calendar.db"
                if fname not in zf.namelist():
                    zf.write(calendar_db, fname)
            if os.path.exists(packages_list):
                fname = "dump/data/system/packages.list"
                if fname not in zf.namelist():
                    zf.write(packages_list, fname)
    try: os.remove(mmssms_db)
    except: pass
    try: os.remove(call_db)
    except: pass
    try: os.remove(contact_db)
    except: pass
    try: os.remove(calendar_db)
    except: pass
    try: os.remove(packages_list)
    except: pass
    change.set(1)

def ufed_style_files(change, ufed_folder, zip, zipname, starttime, text):
    text.configure(text="Creating UFED-Style Report files.")
    with open(os.path.join(ufed_folder, "InstalledAppsList.txt"), "w") as apps_file:
        for app in all_apps:
            apps_file.write(f"{app}\n")
    #Contacts
    text.configure(text="Creating UFED-Style Report files.\nQuery: content://com.android.contacts/data/phones")
    contact_query = adb_call(device.shell, "content query --uri content://com.android.contacts/data/phones", rstrip=False)
    contact_json = content_to_json(contact_query, "com.android.contacts/data/phones")
    #Calls
    text.configure(text="Creating UFED-Style Report files.\nQuery: content://call_log/calls")
    calls_query = adb_call(device.shell, "content query --uri content://call_log/calls", rstrip=False)
    calls_json = content_to_json(calls_query, "call_log/calls")
    #Calendar
    text.configure(text="Creating UFED-Style Report files.\nQuery: content://com.android.calendar/event_entities")
    calendar_query = adb_call(device.shell, "content query --uri content://com.android.calendar/event_entities", rstrip=False)
    calendar_json = content_to_json(calendar_query, "com.android.calendar/event_entities")
    #SMS
    text.configure(text="Creating UFED-Style Report files.\nQuery: content://sms")
    sms_query = adb_call(device.shell, "content query --uri content://sms", rstrip=False)
    sms_json = content_to_json(sms_query, "sms")
    #MMS
    text.configure(text="Creating UFED-Style Report files.\nQuery: content://mms")
    mms_query = adb_call(device.shell, "content query --uri content://mms", rstrip=False)
    mms_json = content_to_json(mms_query, "mms")
    text.configure(text="Creating UFED-Style Report files.\nQuery: content://mms/part")
    mms_part_query = adb_call(device.shell, "content query --uri content://mms/part", rstrip=False)
    mms_part_json = content_to_json(mms_part_query, "mms/part")
    text.configure(text="Creating UFED-Style Report files.\nQuery: content://mms/addr")
    mms_addr_query = adb_call(device.shell, "content query --uri content://mms/addr", rstrip=False)
    mms_addr_json = content_to_json(mms_addr_query, "mms/addr")

    end = datetime.now()
    local_timezone = datetime.now(timezone.utc).astimezone().tzinfo
    utc_offset = end.astimezone().utcoffset()
    utc_offset_hours = utc_offset.total_seconds() / 3600
    if utc_offset_hours >= 0:
        sign = "+"
    else:
        sign = "-"
    output_format = "%d/%m/%Y %H:%M:%S"
    endtime = str(end.strftime(output_format)) + " (" + sign + str(int(utc_offset_hours)) + ")"

    #Report.xml
    text.configure(text="Creating UFED-Style Report files.\nCreating Report.xml")
    xml_path = os.path.join(ufed_folder, "report.xml")
    reportxml = ufed_style.ufd_report_xml(contact_json, calls_json, calendar_json, sms_json, mms_json, mms_part_json, mms_addr_json, brand, model, software, build, imei, ad_id, starttime, endtime, a_version, f"{zipname}.zip")
    with open(xml_path, "w", encoding="utf-8", errors="ignore") as xml_file:
        xml_file.write(reportxml)
    with zipfile.ZipFile(f'{os.path.join(ufed_folder, zipname)}.zip', mode="a") as zf:
        zf.write(xml_path, "logical/Report.xml")
    try: os.remove(xml_path)
    except: pass

    #UFD-File
    global f_hash
    f_hash = None
    text.configure(text="Creating UFED-Style Report files.\nCalculating Zip-Hash. This may take a while.")
    try:
        with open(f'{os.path.join(ufed_folder, zipname)}.zip', 'rb', buffering=0) as z:
            z_hash = sha256_file(z)
            f_hash = z_hash
    except Exception as error:
        log(f"Error hashing UFED ZIP: {error}")
        z_hash = " Error - SHA256 calculation failed"

    text.configure(text="Creating UFED-Style Report files.\nCreating UFD-File")
    global bu_pass
    ufd_text = "[Backup]\nSharedBackupEnabled=True\nType=ZIP\nZIPLogicalPath=backup\n\n" + "[DeviceInfo]\nChipset=" + d_platform + "\nModel=" + model + "\nOS=" + software + "\nSecurityPatchLevel=" + spl + "\nVendor=" + brand + \
    "\n\n[Dumps]\nBackup=" + zipname + ".zip\nXML=" + zipname + ".zip\n\n[ExtractionStatus]\nExtractionStatus=Success\n\n[General]\nADBPull=True\nAcquisitionTool=ALEX by Christian Peter\nAndroid_ID=" + ad_id

    if bu_pass != None:
        ufd_text = ufd_text + "\nBackupPassword=12345"

    ufd_text = ufd_text + "\nConnectionType=Cable No. 100 or 170\nDate=" + starttime + "\nDevice=Report\nEndTime=" + \
        endtime + "\nExtractionMethod=ADB_BACKUP\nExtractionType=AdvancedLogical\nFullName=" + fname_s + "\nGUID=\nInternalBuild=\nMachineName=\nModel=" + model + \
        "\nSuggested = Profile\nUfdVer=1.2\nUnitId=\nUserName=\nVendor=Detected Model\nVersion=other\n\n[InstalledApps]\nFile=InstalledAppsList.txt\n\n[SHA256]\n" + zipname + ".zip=" + z_hash.upper() + "\n\n[XML]\nType=ZIP\nZIPLogicalPath=logical/Report.xml"


    with open(f'{os.path.join(ufed_folder, zipname)}.ufd', "w") as ufdf:
        ufdf.write(ufd_text)

    change.set(1)

def check_bu_pass(bu_file, change, password=None):
    try:
        with open(bu_file, "rb") as f:
            ab_decrypt.parse_header(f, password)
            change.set(1)
    except Exception as e:
        if "no android backup file" in str(e).lower():
            change.set(3)
        else:
            change.set(2)


def get_data_size(data_path, change):
    global total_size
    size_cmd = adb_call(device.shell, f"du -ks {data_path} 2>/dev/null")
    try:
        total_size = int(size_cmd.split()[0])*1024
    except Exception as e:
        #print(e)
        total_size = 1
    change.set(1)

#Device clock and state at the start of an acquisition. Never stops the acquisition: returns None if the record cannot be started.
def start_record(what):
    try:
        return acquisition_record.AcquisitionRecord(lambda cmd: adb_call(device.shell, cmd), log, what, serial=snr_id, version=a_version)
    except Exception as e:
        log(f"Acquisition record not started: {type(e).__name__}: {e}")
        return None

#Device clock and state at the end of an acquisition, written into the ZIP (name) or to a file of its own (path)
def end_record(record, zip_path=None, name=None, path=None):
    if record is None:
        return
    try:
        if path is not None:
            record.write_file(path)
        else:
            record.write_into_zip(zip_path, name)
    except Exception as e:
        log(f"Acquisition record not written: {type(e).__name__}: {e}")

def do_hash_file(change, filename, physical=False):
    global f_hash
    f_hash = None
    try:
        with open(filename, 'rb') as f:
            f_hash = sha256_file(f)
    except Exception as e:
        log(f"Error hashing file: {e}")
        print(e)
        f_hash = None
    if physical == False:
        change.set(1)

linked_folders_logged = set()

#The folders of the list without those that are an earlier folder of the list on the device: a link to it, the target of it, or a folder inside it.
#On current devices /system/product, /system/vendor and /etc are links (to /product, /vendor and /system/etc). Pulled under both names the files are in the ZIP twice.
#The first name in the list is kept. If the device cannot resolve the paths the list is returned as it is.
def without_linked_folders(folders):
    script = 'for d; do echo "$(realpath "$d" 2>/dev/null || readlink -f "$d" 2>/dev/null)"; done'
    try:
        quoted = " ".join("'" + folder.replace("'", "'\\''") + "'" for folder in folders)
        real_paths = adb_call(device.shell, f"sh -c '{script}' sh {quoted}").split("\n")[:len(folders)]
    except Exception:
        return list(folders)
    if len(real_paths) != len(folders):
        return list(folders)
    kept = []
    kept_real = []
    for folder, real in zip(folders, real_paths):
        real = real.strip().rstrip("/")
        earlier = next((name for name, known in kept_real if real.startswith("/") and (real == known or real.startswith(known + "/"))), None)
        if earlier is not None:
            if folder not in linked_folders_logged:
                linked_folders_logged.add(folder)
                log(f"{folder} is {real} on the device and is pulled as {earlier}. It is not pulled a second time.")
            continue
        kept.append(folder)
        if real.startswith("/"):
            kept_real.append((folder, real))
    return kept

def create_case_backup(bu_fname, bu_ext, bu_desc, type, method, bu_hash, case_begin, case_end, ufd=None):
    bu_files = []
    bu_size = os.path.getsize(bu_fname)
    bu_file = {
        "Type": "forensic-image",
        "FileName": bu_fname,
        "extension": bu_ext,
        "Filesize": bu_size,
        "isDirectory": False,
        "SHA256": bu_hash
    }
    bu_files.append(bu_file)
    if ufd:
        ufd_fname = ufd
        ufd_sha256 = None
        with open(ufd, "rb") as f:
                try:
                    ufd_sha256 = sha256_file(f)
                except Exception as e:
                    log(f"Error hashing ufd-file: {e}")
                    ufd_sha256 = None
        ufd_size = os.path.getsize(ufd_fname)
        ufd_file = {
            "Type": "forensic-metadata",
            "FileName": ufd_fname,
            "extension": "ufd",
            "Filesize": ufd_size,
            "isDirectory": False,
            "SHA256": ufd_sha256
        }
        bu_files.append(ufd_file)

    case_backup = {
        "description": bu_desc,
        "tool_version": a_version,
        "ExtractionType": type,
        "ExtractionMethod": method,
        "Files": bu_files,
        "startTime": case_begin,
        "endTime": case_end
        }
    return case_backup

def create_multi_file_case_backup(bu_files, type, method, bu_desc, case_begin, case_end):
    bu_case_files = []
    for bu_file in bu_files:
        bu_size = os.path.getsize(bu_file['bu_fname'])
        bu_case_file = {
            "Type": "forensic-image",
            "FileName": bu_file['bu_fname'],
            "extension": bu_file['bu_ext'],
            "Filesize": bu_size,
            "isDirectory": False,
            "SHA256": bu_file['bu_hash']
        }
        bu_case_files.append(bu_case_file)

    case_backup = {
        "description": bu_desc,
        "tool_version": a_version,
        "ExtractionType": type,
        "ExtractionMethod": method,
        "Files": bu_case_files,
        "startTime": case_begin,
        "endTime": case_end
        }
    return case_backup

def screenshot_case_json(filepath, sha256, case_path, case_begin, app_name=None, chat_name=None, direction=None, shot_device=None):
    case_end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    backup = create_case_backup(
        bu_fname=filepath, bu_ext=".png", bu_desc="ALEX Screenshot",
        type="Logical", method="Chat Capture" if direction is not None else "Screenshot",
        bu_hash=sha256, case_begin=case_begin, case_end=case_end)
    backup["Files"][0]["Type"] = "screenshot"
    backup["Files"][0]["FileName"] = os.path.basename(filepath)
    if direction is not None:
        backup["Configuration"] = {"AppName": app_name, "ConversationPartner": chat_name,
                                   "CaptureDirection": direction}
    call_case_json(case_device if shot_device is None else shot_device, backup, case_path)

def call_case_json(case_device, case_backup, case_json_name, change=None):
    case_json = case_uco.backup_case_json(case_device, case_backup)
    with open(case_json_name, "w", encoding="utf-8") as f:
        json.dump(case_json, f, indent=4)
    if change != None:
        change.set(1)

def pull_dir_mod(self, src: str, dst: typing.Union[str, pathlib.Path], text, prog_text, progress, change, exist_ok: bool = True, zip=None, mode="default") -> int:
    """Pull directory from device:src into local:dst

    Returns:
        total files size pulled

    Modified function from adbutils for percentage output
    """

    text.configure(text=f"Extracting: {src[:60]}")
    rootf = src
    def rec_pull_contents(src: str, dst: typing.Union[str, pathlib.Path], rootf: str, rel_in_zip: str, prog_text, progress, exist_ok: bool = True) -> int:
        s = 0
        global data_size
        global total_size

        items = list(adb_call(self.iter_directory, src))

        items = list(filter(
            lambda i: i.path != '.' and i.path != '..',
            items
        ))

        dirs = [f for f in items if (f.mode & stat.S_IFMT(f.mode)) == stat.S_IFDIR]
        files = [f for f in items if (f.mode & stat.S_IFMT(f.mode)) == stat.S_IFREG]


        for dir in dirs:
            dirout = dir.path
            if platform.uname().system == 'Windows':
                dirout = re.sub(r"[\s?%*:|\"<>\x7F\x00-\x1F]", "-", dir.path)
                if dir.path != dirout:
                    log(f"Renamed {dir.path} to {dirout}")
            new_src:str = append_path(src, dir.path)
            new_dst:pathlib.Path = pathlib.Path(append_path(dst, dirout))
            os.makedirs(new_dst, exist_ok=exist_ok)
            if mode == "ufed":
                zip_dir_path = f'backup/{rootf.strip("/")}/{rel_in_zip}/{dir.path}/'.replace("//", "/")
            elif mode == "prfs":
                zip_dir_path = f'dump/{rootf.strip("/")}/{rel_in_zip}/{dir.path}/'.replace("//", "/")
            else:
                zip_dir_path = f'{rootf.strip("/")}/{rel_in_zip}/{dir.path}/'.replace("//", "/")
            #print(zip_dir_path)
            zip.writestr(zip_dir_path, b'')
            new_rel = f"{rel_in_zip}/{dir.path}"
            s += rec_pull_contents(new_src, new_dst, rootf, new_rel, prog_text, progress, exist_ok=exist_ok)

        for file in files:
            fileout = file.path
            if platform.uname().system == 'Windows':
                fileout = re.sub(r"[\s?%*:|\"<>\x7F\x00-\x1F]", "-", file.path)
                if file.path != fileout:
                    log(f"Renamed {file.path} to {fileout}")

            new_src:str = append_path(src, file.path)
            new_dst:str = append_path(dst, fileout)
            try:
                try:
                    mtime = adb_call(self.stat, new_src).mtime.timestamp()
                except:
                    mtime = datetime.fromisoformat('1980-01-01').timestamp()
                size = adb_call(self.pull_file, new_src, new_dst)
                try:
                    if mtime < datetime.fromisoformat('1980-01-01').timestamp():
                        mtime = datetime.fromisoformat('1980-01-01').timestamp()
                    os.utime(new_dst, (mtime, mtime))
                except:
                    pass
            except Exception as e:
                if is_disk_full(e):
                    raise
                log(f"Error pulling: {new_src}")
                size = 0
                try: os.remove(new_dst)                                                                                 #a partly pulled file must not go into the archive as if it was complete
                except OSError: pass
                continue
            try:
                with open(new_dst, "rb") as f:
                    data = f.read()
                if mode == "ufed":
                    zip_rel_path = f'backup/{rootf.strip("/")}/{rel_in_zip}/{file.path}'.replace("//", "/")
                elif mode == "prfs":
                    zip_rel_path = f'dump/{rootf.strip("/")}/{rel_in_zip}/{file.path}'.replace("//", "/")
                else:
                    zip_rel_path = f'{rootf.strip("/")}/{rel_in_zip}/{file.path}'.replace("//", "/")
                zip_info = zipfile.ZipInfo(zip_rel_path)
                dt = datetime.fromtimestamp(mtime) or datetime.now()
                zip_info.date_time = dt.timetuple()[:6]
                zip.writestr(zip_info, data)
                os.remove(new_dst)
            except Exception as e:
                if is_disk_full(e):
                    raise
                log(f"Error zipping: {new_dst}: {e}")
                print(f"Error zipping {new_dst}: {e}")

            s += size
            data_size += size
            if total_size == 1:
                progress.set((data_size % 100) / 100)
                prog_text.configure(text=f"{data_size/1024/1024:.1f} MB written")
                prog_text.update()
                progress.update()
            else:
                if data_size > total_size:
                    data_size = total_size
                perc = (100 / total_size) * data_size
                prog_text.configure(text=f"{round(perc)}%")
                progress.set(perc/100)
                prog_text.update()
                progress.update()

        return s


    if isinstance(dst, str):
        dst = pathlib.Path(dst)

    os.makedirs(dst, exist_ok=exist_ok)
    try:
        func_size = rec_pull_contents(src, dst, rootf, rel_in_zip="", prog_text=prog_text, progress=progress, exist_ok=exist_ok)
        log(f"Pulled {rootf}")
        change.set(1)
        return func_size
    except Exception as e:
        if is_disk_full(e):
            #the incomplete archive cannot be used: remove it and the temp folder, which also frees space for the log
            removed = None
            if zip is not None:
                try: zip.close()
                except Exception: pass
                try:
                    os.remove(zip.filename)
                    removed = f"Removed the incomplete archive {os.path.basename(zip.filename)}"
                except Exception as e2:
                    removed = f"Could not remove the incomplete archive {zip.filename}: {e2}"
            shutil.rmtree(dst, ignore_errors=True)
            log(f"The output drive is full. Stopped pulling {rootf}")
            if removed:
                log(removed)
            change.set(3)
            return 0
        log(f"Error pulling {rootf}: {e}")
        zip.close()
        change.set(2)
        return 0

# Check for root via su
def has_root(change, timeout=30):
    global c_su
    global has_exec_out
    result_holder = {"value": None}

    def check_root():
        global c_su
        try:
            check_whoami = adb_call(device.shell, "echo 'whoami' | su").strip()
            if check_whoami == "whoami":
                c_su = True
                check_whoami = adb_call(device.shell, "su -c whoami").strip()
            if "not found" in check_whoami:
                check_id = adb_call(device.shell, "echo 'id' | su")
                if "root" in check_id:
                    check_whoami = "root"
            result_holder["value"] = check_whoami == "root"
            check_c_su = adb_call(device.shell, "su -c 'echo alex'").strip()
            if check_c_su == "alex":
                c_su = True
            #print(result_holder["value"])
        except Exception:
            result_holder["value"] = False

    thread = threading.Thread(target=check_root)
    thread.start()
    thread.join(timeout)

    if thread.is_alive():
        change.set(3)
        return False
    if result_holder["value"] == True:
        change.set(1)
        return True
    else:
        change.set(2)
        return True


def device_has_su() -> bool:
    try:
        result = run(
            adb_cmd("shell", "which", "su"),
            capture_output=True, text=True
        )
        if "not found" in result.stdout.lower() or "not found" in result.stderr.lower():
            return False
        return result.stdout.strip() != ""
    except Exception as e:
        print(e)
        return False

def supports_exec_out() -> bool:
    cmd = adb_cmd("exec-out", "echo", "OK")

    proc = run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
    )

    if proc.returncode != 0:
        return False

    return proc.stdout.strip() == b"OK"

def temp_dirty_cow(change, timeout=30):
    global dshell
    dshell = False
    if "armeabi" in abi:
        dcow_bin = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2016-5195", "arm", "dirtycow")
        rnas_bin = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2016-5195", "arm", "run-as")
    elif abi == "x86":
        dcow_bin = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2016-5195", "x86", "dirtycow")
        rnas_bin = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2016-5195", "x86", "run-as")
    elif abi == "x86_64":
        dcow_bin = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2016-5195", "x86_64", "dirtycow")
        rnas_bin = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2016-5195", "x86_64", "run-as")
    else:
        dcow_bin = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2016-5195", "arm64", "dirtycow")
        rnas_bin = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2016-5195", "arm64", "run-as")
    remote_dcow = "/data/local/tmp/dcow"
    remote_rnas = "/data/local/tmp/run-as"
    try:
        run(adb_cmd("push", dcow_bin, remote_dcow), check=True)
        log("Pushed dcow binary to /data/local/tmp")
        run(adb_cmd("push", rnas_bin, remote_rnas), check=True)
        log("Pushed run-as binary to /data/local/tmp")
    except Exception as e:
        print(e)
        pass
    run(adb_cmd("shell", f"chmod 777 {remote_dcow}"), check=True)
    run(adb_cmd("shell", "/data/local/tmp/dcow /data/local/tmp/run-as /system/bin/run-as --no-pad"), check=True)
    time.sleep(4)
    try:
        stream = adb_call(device.shell, "run-as", stream=True)
        try:
            check_dirty = stream.recv(4096)
        finally:
            stream.close()

        if "root" in check_dirty.decode():
            """
            with dirty_shell.DirtyShell(["shell", "run-as"], serial=snr_id) as ds:
                print(ds.execute("id"))
            """
            dshell = True
            change.set(1)
            return True
        else:
            change.set(2)
            return False
    except Exception as e:
        print(e)
        change.set(2)
        return False

def temp_initroot(change, text, m_init_device, timeout=120):
    paddings ={"shamu":         [0x0, 0x11000000],
               "condor":        [0x02000000, 0x0E000000],
               "cedric":        [0x02000000, 0xA0100000],
               "athene":        [0x02000000, 0x90000000],
               "harpia":        [0x04000000, 0x90000000],
               "thea":          [0x04000000, 0x11000000],
               "peregrine":     [0x04000000, 0x11000000],
               "falcon":        [0x04000000, 0x11000000],
               "titan":         [0x04000000, 0x11000000],}

    b_info_text = "Attempt to gain temp-root via CVE-2016-10277 (initroot).\nPlease Wait ..."
    info_text = f"{b_info_text}\n\nCurrent step: Reboot to fastboot"
    text.configure(text=info_text)
    run(adb_cmd("reboot", "bootloader"), check=True)
    #device.shell("reboot bootloader")
    time.sleep(4)
    wait_start = time.time()
    while not fb.is_device_connected():
        time.sleep(1)
        if time.time() - wait_start > timeout:
            break
    if fb.is_device_connected():
        info_text = f"{b_info_text}\n\nCurrent step: Found device in fastboot mode"
        text.configure(text=info_text)
        time.sleep(1)
        padding = paddings.get(m_init_device)[0]
        scratch = paddings.get(m_init_device)[1]
        initrd_address = f"0x{scratch + padding:08X}"
        payload = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2016-10277", "payload", m_init_device, "payload.cpio.gz")
        init_payload = Path(payload)
        initram_size = init_payload.stat().st_size
        with tempfile.NamedTemporaryFile(suffix=".img", delete=False) as tmp:
            temp_path = Path(tmp.name)
            tmp.seek(padding)
            with init_payload.open("rb") as src:
                while chunk := src.read(1024 * 1024):
                    tmp.write(chunk)
            tmp.truncate(padding + initram_size)

        info_text = f"{b_info_text}\n\nCurrent step: Sending modified initramfs"
        text.configure(text=info_text)
        fb.run("flash", "aleph", str(temp_path))
        time.sleep(4)
        temp_path.unlink(missing_ok=True)
        info_text = f"{b_info_text}\n\nCurrent step: Set initrd address"
        text.configure(text=info_text)
        result = fb.run("oem", "config", "fsg-id", f"a initrd={initrd_address},{initram_size}")
        time.sleep(2)
        #print(result)
        fb.run("continue")
        time.sleep(2)
        info_text = f"{b_info_text}\n\nCurrent step: Reboot device"
        text.configure(text=info_text)
        if wait_for_adb(device, timeout=180):
            log("device rebooted")
            info_text = f"{b_info_text}\n\nCurrent step: Waiting for device"
            text.configure(text=info_text)
            time.sleep(7)
            try:
                adb_call(device.shell, "echo ready")
            except:
                if not other_devices_attached():
                    restart_adb()
            if "error" in str(result):
                change.set(2)
            else:
                change.set(1)
        else:
            log("device lost after fastboot")
            change.set(2)
    else:
        change.set(2)

def fix_initroot_bootloop(change, text, timeout=30):

    b_info_text = "Reset initramfs value.\nPlease Wait ..."
    info_text = f"{b_info_text}\n\nCurrent step: Reboot to fastboot"
    text.configure(text=info_text)
    run(adb_cmd("reboot", "bootloader"), check=True)
    #device.shell("reboot bootloader")
    time.sleep(4)
    wait_start = time.time()
    while not fb.is_device_connected():
        time.sleep(1)
        if time.time() - wait_start > timeout:
            break
    if fb.is_device_connected():
        info_text = f"{b_info_text}\n\nCurrent step: Reset initrd to default values"
        text.configure(text=info_text)
        result = fb.run("oem", "config", "fsg-id", f'a initrd=\"\"')
        time.sleep(2)
        #print(result)
        fb.run("continue")
        time.sleep(2)
        change.set(1)

def temp_mtk_su(change, timeout=30):
    result_holder = {"value": None}
    if "armeabi" in abi:
        mtk_su_bin = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2020-0069", "arm", "mtk-su")
    else:
        mtk_su_bin = os.path.join(os.path.dirname(__file__), "ressources" , "cve", "2020-0069", "arm64", "mtk-su")
    remote_path = "/data/local/tmp/mtk-su"
    try:
        run(adb_cmd("push", mtk_su_bin, remote_path), check=True)
        log("Pushed mtk-su binary to /data/local/tmp")
    except Exception as e:
        print(e)
        pass
    run(adb_cmd("shell", f"chmod 755 {remote_path}"), check=True)
    try:
        result_holder["value"] = adb_call(device.shell, f"{remote_path} -c whoami").strip() == "root"

    except Exception as e:
        print(e)
        result_holder["value"] = False
    if result_holder["value"] == True:
        change.set(1)
        return True
    else:
        change.set(2)
        return True

def wait_for_adb(device, timeout=40, interval=1):
    start = time.monotonic()

    while time.monotonic() - start < timeout:
        try:
            adb_call(device.shell, "echo ready")
            return True
        except Exception:
            pass
        time.sleep(interval)

    return False

def restart_adb():
    run(
        ["adb", "kill-server"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=5,
    )

    time.sleep(0.5)

    result = run(
        ["adb", "start-server"],
        capture_output=True,
        text=True,
        timeout=10,
    )

    return result.returncode == 0

#ALEX "logging"
def log(text):
    if not cwd_selected:
        return
    try:
        with open(f"ALEX_log_{snr}.log", 'a', encoding="utf-8") as logfile:
            logtime = str(datetime.now().strftime("%d/%m/%Y %H:%M:%S"))
            logfile.write(f"{logtime}: {text}\n")
    except OSError:
        pass                                                                    #e.g. the output drive is full: a lost log line must not stop the extraction

#True if an error means the drive is full (on Windows, WinError 112 is mapped to ENOSPC as well)
def is_disk_full(e):
    return isinstance(e, OSError) and e.errno == errno.ENOSPC

#subprocess helper
def run(cmd, **kwargs):
    log_process(cmd, **kwargs)
    if sys.platform == "win32":
        kwargs.setdefault("creationflags", subprocess.CREATE_NO_WINDOW)

    return subprocess.run(cmd, **kwargs)

def Popen(cmd, **kwargs):
    log_process(cmd, **kwargs)
    if sys.platform == "win32":
        kwargs.setdefault("creationflags", subprocess.CREATE_NO_WINDOW)

    return subprocess.Popen(cmd, **kwargs)

def sanitize_for_pdf(text) -> str:
    """Replace characters unsupported by standard PDF fonts with safe ASCII equivalents."""
    if not isinstance(text, str):
        text = str(text) if text is not None else ""
    result = []
    for ch in text:
        if ch in _CHAR_REPLACEMENTS:
            result.append(_CHAR_REPLACEMENTS[ch])
        elif ord(ch) > 0x017E and unicodedata.category(ch).startswith('C'):
            # Drop control/format characters outside Latin Extended-B
            pass
        else:
            result.append(ch)
    return ''.join(result)

cwd_selected = False
device = None
snr_id = None
selected_serial = None                                                                                                  #device chosen in the window when several are attached
fixed_serial = serial_from_argv(sys.argv) or os.environ.get("ANDROID_SERIAL") or None                                   #device named at start: --serial / -s or ANDROID_SERIAL
device_auto = None
fb = fastboot.Fastboot()
fb_found = (fb.version_string or "found") if fb.available else "not found"
zytotal =0
paired = False
apps = []
all_apps = []
apps_path=[]
adb = None
state = None
show_root = False
mtk_su = False
initroot = False
dshell = False
c_su = False
has_exec_out = True
bu_pass = None
f_hash = None
case_number = ""
case_name = ""
evidence_number = ""
examiner = ""
device_info = ""

# Map of known problematic look-alike / exotic Unicode characters to safe PDF replacements
_CHAR_REPLACEMENTS = {
    '\uFE6B': '@',   # ﹫ SMALL COMMERCIAL AT
    '\uFF20': '@',   # ＠ FULLWIDTH COMMERCIAL AT
    '\uFE50': ',',   # ﹐ SMALL COMMA
    '\uFE51': ',',   # ﹑ SMALL IDEOGRAPHIC COMMA
    '\uFE52': '.',   # ﹒ SMALL FULL STOP
    '\uFE54': ';',   # ﹔ SMALL SEMICOLON
    '\uFE55': ':',   # ﹕ SMALL COLON
    '\uFE56': '?',   # ﹖ SMALL QUESTION MARK
    '\uFE57': '!',   # ﹗ SMALL EXCLAMATION MARK
    '\uFE58': '-',   # ﹘ SMALL EM DASH
    '\uFF01': '!',   # ！ FULLWIDTH EXCLAMATION MARK
    '\uFF0C': ',',   # ， FULLWIDTH COMMA
    '\uFF0E': '.',   # ． FULLWIDTH FULL STOP
    '\uFF1A': ':',   # ： FULLWIDTH COLON
    '\uFF1B': ';',   # ； FULLWIDTH SEMICOLON
    '\uFF1F': '?',   # ？ FULLWIDTH QUESTION MARK
    '\uFF3B': '[',   # ［ FULLWIDTH LEFT SQUARE BRACKET
    '\uFF3D': ']',   # ］ FULLWIDTH RIGHT SQUARE BRACKET
    '\uFF08': '(',   # （ FULLWIDTH LEFT PARENTHESIS
    '\uFF09': ')',   # ） FULLWIDTH RIGHT PARENTHESIS
    '\uFF0D': '-',   # － FULLWIDTH HYPHEN-MINUS
    '\uFF3F': '_',   # ＿ FULLWIDTH LOW LINE
    '\u2026': '...', # … HORIZONTAL ELLIPSIS
    '\u2013': '-',   # – EN DASH
    '\u2014': '-',   # — EM DASH
    '\u2018': "'",   # ' LEFT SINGLE QUOTATION MARK
    '\u2019': "'",   # ' RIGHT SINGLE QUOTATION MARK
    '\u201C': '"',   # " LEFT DOUBLE QUOTATION MARK
    '\u201D': '"',   # " RIGHT DOUBLE QUOTATION MARK
}

# Problematic Characters for logs
undict ={'â€¦': '…',"â€ž":"„" ,'â€“': '–', 'â€™': '’', "â€\x9d":"”",
         "â€š":"„","â€°":"‰",
         'â€œ': '“', "â€”":'—', "Â\xad":" ",'Ã©':"é",'â‚¬':'€',
         "â€˜":"‘",'Â£':"£","Ã¢":"â","Â©":"©",'Ã£':"ã","Ãº":'ú',
         'Ã¤':'ä',"â€¢":"•",'Ã¡':'á','Ã¼':'ü',"Â¢":'¢',"Ã±":"ñ",
         'Â½':'Ž','Ã‰':'É','Â¥':'¥','Ã§':'ç','Ã´':'´','Â®':'®',
         'Â¦':'¦',"Ã¯":"ï",'Ã¶':'ö','Â´':"´","Ëœ":"˜",'Â»':'»',
         'Ã«':"ë","Ã‡":"Ç","Ã³":"ó","Ãµ":"õ","Ã®":"î","Â¾":'¾',
         "Â¼":"¼","Â°":"°","Ã–":"Ö","Ã¥":'å',"Ã¨":"è","Â¯":"¯",
         "Â¬":"¬","Ã„":"Ä","Â§":"§","Ãœ":"Ì","Â¤":"¤","Â·":'·',
         "Â±":"±","Ã²":"ò","Ãƒ":"Ã","ÃŸ":"ß","Ã’":"Ò",'â': '—',
         "Â¡":"¡","Ãª":"ê","Â«":"«",'â': '\u2009', 'â': '–',
         "Ã\x8d":"Í","Ã\x81":'Á',"Ã\xad":"í","Ã¦":"æ","Â¿":"¿","Ã¸":"ø",
         "Ã®":"î","Ã½":"ý","Ã»":"û","Ã¹":"ù","Å½":"Ž","Â¨":"¨","Âµ":"µ",
         "Â²":"²","Â³":"³","Ã¨":"è","Â¹":"¹","â„¢":"™","Ã¤":"ä","Ã“":"Ó"}

guiv = "default"
try:
    for arg in sys.argv[1:]:                                                                                            #the size may come before or after --serial
        if arg in ("1368", "1024", "800") and arg != fixed_serial:
            guiv = arg
            break
except:
    pass

if guiv == "default":
    resx = 1100
    resy = 600
    leftx = 340
    rightx = 760
    fsize = 14
    b_button_offset_x = 415
    b_button_offset_y = 410
    sb_button_offset_x = 525
    right_content = 400

elif guiv == "1024":
    resx = 1024
    resy = 600
    leftx = 330
    rightx = 694
    fsize = 14
    b_button_offset_x = 355
    b_button_offset_y = 410
    sb_button_offset_x = 525
    right_content = 360

elif guiv == "800":
    scaling = 0.8
    ctk.set_window_scaling(scaling)
    ctk.set_widget_scaling(scaling)
    resx = 1000
    resy = 600
    leftx = 330
    rightx = 680
    fsize = 14
    b_button_offset_x = 330
    b_button_offset_y = 410
    sb_button_offset_x = 525
    right_content = 340

elif guiv == "1368":
    resx = 1358
    resy = 764
    leftx = 460
    rightx = 800
    fsize = 16
    b_button_offset_x = 545
    b_button_offset_y = 460
    sb_button_offset_x = 655
    right_content = 500

if __name__ == "__main__":
    app = MyApp()
    app.mainloop()

#Restart the app
def restart():
    app.destroy()
    app = MyApp()
    app.mainloop()
