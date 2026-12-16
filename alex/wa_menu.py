import os
import platform
import threading
from datetime import datetime
from pathlib import Path

import customtkinter as ctk

from alex import wa_decrypt


class WaMenu:
    """WhatsApp .crypt15 decryption screens for Data Operations."""

    def __init__(self, app, log, content_width):
        self.dynamic_frame = app.dynamic_frame
        self.stfont = app.stfont
        self.switch_menu = app.switch_menu
        self.wa_log = log
        self.content_width = content_width

    def _wa_build_keygrid(self, parent, on_change=None):
        """4x4 grid of 4-char hex boxes for the 64-digit WhatsApp E2E key.
        Returns a controller with .get() / .clear() / .set_disabled(bool)."""
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        boxes = []
        HEX = set("0123456789abcdefABCDEF")

        # Pre-declare counter so the nested helpers close over it.
        counter_ref = {"w": None}

        def refresh_counter():
            filled = sum(len(b.get()) for b in boxes)
            remaining = max(0, 64 - filled)
            w = counter_ref["w"]
            if w is not None:
                if remaining:
                    w.configure(text=f"{filled} of 64 digits — {remaining} remaining",
                                text_color="#9aa0a6")
                else:
                    w.configure(text="64 of 64 digits", text_color="#80FD9C")
            if on_change:
                try:
                    on_change(filled)
                except Exception:
                    pass

        def make_handlers(idx):
            """Closure per index — avoids relying on event.widget identity,
            which CustomTkinter reports as the inner tk.Entry."""

            def on_key_release(event):
                if event.keysym in ("Shift_L", "Shift_R", "Control_L", "Control_R",
                                    "Left", "Right", "Tab"):
                    return
                box = boxes[idx]
                val = box.get()
                # Drop anything non-hex that slipped through, cap at 4 chars,
                # and upper-case for parity with WhatsApp's own display.
                cleaned = "".join(ch for ch in val if ch in HEX).upper()[:4]
                if cleaned != val:
                    box.delete(0, "end")
                    box.insert(0, cleaned)
                ctrl_held = bool(event.state & 0x4)
                if len(cleaned) >= 4 and idx < len(boxes) - 1 and event.keysym != "BackSpace" and not ctrl_held:
                    boxes[idx + 1].focus_set()
                refresh_counter()

            def on_backspace(event):
                box = boxes[idx]
                if idx > 0 and not box.get():
                    boxes[idx - 1].focus_set()
                    try:
                        boxes[idx - 1].icursor("end")
                    except Exception:
                        pass
                    return "break"
                return None

            def on_paste(event):
                try:
                    data = frame.clipboard_get()
                except Exception:
                    return "break"
                cleaned = "".join(ch for ch in data if ch in HEX).upper()
                if not cleaned:
                    return "break"
                start = idx
                # Full-key paste: always start from the first box
                if len(cleaned) >= 60:
                    start = 0
                    for b in boxes:
                        b.delete(0, "end")
                pos = 0
                last = start
                for i in range(start, len(boxes)):
                    if pos >= len(cleaned):
                        break
                    chunk = cleaned[pos:pos + 4]
                    boxes[i].delete(0, "end")
                    boxes[i].insert(0, chunk)
                    pos += len(chunk)
                    last = i
                try:
                    boxes[last].focus_set()
                    boxes[last].icursor("end")
                except Exception:
                    pass
                refresh_counter()
                return "break"

            return on_key_release, on_backspace, on_paste

        for r in range(4):
            for c in range(4):
                e = ctk.CTkEntry(frame, width=78, height=34, corner_radius=6,
                                 justify="center", font=self.stfont)
                e.grid(row=r, column=c, padx=5, pady=3)
                boxes.append(e)
        # Bind after all boxes exist so the closure index is stable.
        for i, box in enumerate(boxes):
            kr, bs, ps = make_handlers(i)
            box.bind("<KeyRelease>", kr)
            box.bind("<BackSpace>", bs)
            box.bind("<<Paste>>", ps)

        counter = ctk.CTkLabel(frame, text="0 of 64 digits — 64 remaining",
                               font=self.stfont, anchor="w", text_color="#9aa0a6")
        counter.grid(row=4, column=0, columnspan=4, sticky="w", padx=6, pady=(2, 0))
        counter_ref["w"] = counter

        class _Controller:
            def get(_self):
                return "".join(b.get() for b in boxes)

            def clear(_self):
                for b in boxes:
                    b.configure(state="normal")
                    b.delete(0, "end")
                try:
                    boxes[0].focus_set()
                except Exception:
                    pass
                refresh_counter()

            def set_disabled(_self, disabled):
                for b in boxes:
                    b.configure(state="disabled" if disabled else "normal")

            def focus_first(_self):
                try:
                    boxes[0].focus_set()
                except Exception:
                    pass

            @property
            def widget(_self):
                return frame

        return _Controller()

    def show_wa_menu(self):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        self.skip = ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {Path.cwd()}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont)
        self.skip.grid(row=0, column=0, columnspan=2, sticky="w")
        self.menu_buttons = [
            ctk.CTkButton(self.dynamic_frame, text="Single .crypt15\nfile", command=lambda: self.switch_menu("WaFile"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Folder or .zip\n(batch)", command=lambda: self.switch_menu("WaBatch"), width=200, height=70, font=self.stfont),
            ctk.CTkButton(self.dynamic_frame, text="Back", fg_color="#2E2E2E", text_color="#DCE4EE", command=lambda: self.switch_menu("DataMenu"), width=200, height=70, font=self.stfont),
        ]
        self.menu_text = [
            "Decrypt a single msgstore.db.crypt15 or\nwa.db.crypt15 with the 64-hex backup key.",
            "Decrypt every .crypt15 inside a folder or ZIP\nin batch, with a shared key and SHA-256 report.",
            "Return to Data Operations.",
        ]
        self.menu_textbox = []
        for btn in self.menu_buttons:
            self.menu_textbox.append(ctk.CTkLabel(self.dynamic_frame, width=self.content_width, height=70, font=self.stfont, anchor="w", justify="left"))
        r = 1
        i = 0
        for btn in self.menu_buttons:
            btn.grid(row=r, column=0, padx=30, pady=10)
            self.menu_textbox[i].grid(row=r, column=1, padx=10, pady=10)
            self.menu_textbox[i].configure(text=self.menu_text[i])
            r += 1
            i += 1

    def _wa_build_common_header(self, title):
        """Shared top area: ALEX header line + big centered title."""
        ctk.CTkLabel(self.dynamic_frame, text=f"ALEX by Christian Peter  -  Output: {Path.cwd()}", text_color="#3f3f3f", height=60, padx=40, font=self.stfont).pack(anchor="w")
        self.wa_title = ctk.CTkLabel(self.dynamic_frame, text=title, height=40, width=585, font=("standard", 24), justify="left")
        self.wa_title.pack(pady=(4, 8))

    def _wa_show_progress(self, message):
        self.wa_keygrid.clear()
        widgets = self.dynamic_frame.pack_slaves()
        for widget in widgets[widgets.index(self.text) + 1:]:
            widget.destroy()
        self.wa_title.configure(height=60)
        self.wa_title.pack(pady=20)
        self.text.configure(text=message, height=60)
        self.text.pack(anchor="center", pady=25)
        self.prog_text = ctk.CTkLabel(self.dynamic_frame, text="", width=585, height=20,
                                     font=self.stfont, anchor="w", justify="left")
        self.prog_text.pack()

    def _wa_show_back(self):
        self.wa_back_btn = ctk.CTkButton(self.dynamic_frame, text="Back", font=self.stfont,
                                        fg_color="#8c2c27", text_color="#DCE4EE",
                                        command=lambda: self.switch_menu("WaMenu"))
        self.wa_back_btn.pack(pady=40)

    def show_wa_file(self):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        self.wa_input_file = None
        self._wa_build_common_header("WhatsApp - Single file decryption")
        self.text = ctk.CTkLabel(self.dynamic_frame,
                                 text="Choose a .crypt15 database such as msgstore.db.crypt15.\nEnter or paste the 64-digit backup key.",
                                 width=585, height=40, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=(20,5))
        self.wa_file_text = ctk.CTkLabel(self.dynamic_frame,
                                         text="File:    < none selected >",
                                         width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.wa_file_text.pack(anchor="center", pady=4)
        self.wa_browse_btn = ctk.CTkButton(self.dynamic_frame, text="Choose file", font=self.stfont,
                                           command=lambda: self._wa_choose_file())
        self.wa_browse_btn.pack(anchor="center", pady=10)

        ctk.CTkLabel(self.dynamic_frame,
                     text="Backup key (64 hex digits in 16 groups of 4):",
                     width=585, height=18, font=self.stfont,
                     anchor="w", justify="left").pack(anchor="center", pady=(10, 5))

        action_row = ctk.CTkFrame(self.dynamic_frame, fg_color="transparent")
        self.wa_ok_btn = ctk.CTkButton(action_row, text="Decrypt",
                                       font=self.stfont, state="disabled",
                                       command=lambda: self._wa_run_file())
        self.wa_keygrid = self._wa_build_keygrid(
            self.dynamic_frame,
            on_change=lambda n: self.wa_ok_btn.configure(state=("normal" if n == 64 else "disabled")),
        )
        self.wa_keygrid.widget.pack(anchor="center", padx=80, pady=4)

        action_row.pack(anchor="center", pady=10)
        self.wa_clear_btn = ctk.CTkButton(action_row, text="Clear", font=self.stfont,
                                          fg_color="#2E2E2E", text_color="#DCE4EE",
                                          command=lambda: self.wa_keygrid.clear())
        self.wa_clear_btn.grid(row=0, column=0, padx=(0, 10))
        self.wa_ok_btn.grid(row=0, column=1)
        self.wa_back_btn = ctk.CTkButton(action_row, text="Back", fg_color="#8c2c27", text_color="#DCE4EE",
                                        command=lambda: self.switch_menu("WaMenu"))
        self.wa_back_btn.grid(row=0, column=2, padx=(10, 0))

    def _wa_choose_file(self):
        self.wa_browse_btn.configure(state="disabled")
        if platform.uname().system == 'Linux':
            try:
                import crossfiledialog
                p = crossfiledialog.open_file(filter="*.crypt15")
            except Exception:
                p = ctk.filedialog.askopenfilename(filetypes=[("WhatsApp crypt15", "*.crypt15"), ("All files", "*.*")])
        else:
            p = ctk.filedialog.askopenfilename(filetypes=[("WhatsApp crypt15", "*.crypt15"), ("All files", "*.*")])
        self.wa_browse_btn.configure(state="normal")
        if not p:
            self.wa_input_file = None
            self.wa_file_text.configure(text="File:    < none selected >")
            return
        self.wa_input_file = p
        self.wa_file_text.configure(text=f"File:    {os.path.basename(p)}")

    def _wa_run_file(self):
        src = self.wa_input_file
        if not src or not os.path.isfile(src):
            self.text.configure(text="Select a .crypt15 file first.", height=60)
            return
        key_raw = self.wa_keygrid.get() if hasattr(self, "wa_keygrid") else ""
        try:
            key = wa_decrypt.normalize_hex_key(key_raw)
        except wa_decrypt.WaDecryptError as e:
            self.text.configure(text=str(e), height=60)
            return

        base = wa_decrypt._clean_output_name(Path(src).name)
        nombre, extension = os.path.splitext(base)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = Path.cwd() / f"{nombre}_{ts}{extension or '.db'}"

        self._wa_show_progress("Decrypting WhatsApp database...")
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0,
                                           mode="indeterminate", indeterminate_speed=0.5)
        self.progress.pack()
        self.progress.start()

        self._wa_file_done = ctk.IntVar(self.dynamic_frame, 0)
        self._wa_file_result = {"ok": False, "msg": "", "result": None}

        def worker():
            try:
                r = wa_decrypt.decrypt_crypt15(Path(src), key, out_path)
                self._wa_file_result["ok"] = True
                self._wa_file_result["result"] = r
                self.wa_log(f"WA decrypt OK: {src} -> {out_path} sha256={r.sha256_out}")
            except wa_decrypt.WaDecryptError as exc:
                self._wa_file_result["msg"] = str(exc)
                self.wa_log(f"WA decrypt ERROR: {src}: {exc}")
            except Exception as exc:
                self._wa_file_result["msg"] = f"Unexpected error: {exc}"
                self.wa_log(f"WA decrypt UNEXPECTED ERROR: {src}: {exc}")
            self._wa_file_done.set(1)

        threading.Thread(target=worker, daemon=True).start()
        self.dynamic_frame.wait_variable(self._wa_file_done)

        self.progress.stop()
        self.progress.pack_forget()
        self.prog_text.pack_forget()

        if self._wa_file_result["ok"]:
            r = self._wa_file_result["result"]
            msg = (f"Decryption complete.\n"
                   f"Output : {r.output.name}\n"
                   f"Size : {r.bytes_out:,} B\n"
                   f"SHA-256: {r.sha256_out}")
            self.text.configure(text=msg, height=80)
        else:
            self.text.configure(text=f"Failed: {self._wa_file_result['msg']}", height=60)

        self._wa_show_back()

    def show_wa_batch(self):
        for widget in self.dynamic_frame.winfo_children():
            widget.destroy()
        self.wa_input_folder = None
        self.wa_input_zip = None
        self._wa_build_common_header("WhatsApp - Batch decryption")
        self.text = ctk.CTkLabel(self.dynamic_frame,
                                 text="Choose a folder (including subfolders) or a ZIP archive.\nAll .crypt15 files must use the same backup key.",
                                 width=585, height=40, font=self.stfont, anchor="w", justify="left")
        self.text.pack(anchor="center", pady=(20,5))
        self.wa_src_text = ctk.CTkLabel(self.dynamic_frame,
                                        text="Source:    < none selected >",
                                        width=585, height=20, font=self.stfont, anchor="w", justify="left")
        self.wa_src_text.pack(anchor="center", pady=4)
        btn_row = ctk.CTkFrame(self.dynamic_frame, fg_color="transparent")
        btn_row.pack(anchor="center", pady=10)
        self.wa_folder_btn = ctk.CTkButton(btn_row, text="Choose folder", font=self.stfont,
                                           command=lambda: self._wa_choose_folder())
        self.wa_folder_btn.grid(row=0, column=0, padx=(0, 60))
        self.wa_zip_btn = ctk.CTkButton(btn_row, text="Choose ZIP", font=self.stfont,
                                        command=lambda: self._wa_choose_zip())
        self.wa_zip_btn.grid(row=0, column=1)

        ctk.CTkLabel(self.dynamic_frame,
                     text="Backup key (64 hex digits in 16 groups of 4):",
                     width=585, height=18, font=self.stfont,
                     anchor="w", justify="left").pack(anchor="center", pady=(10, 5))

        action_row = ctk.CTkFrame(self.dynamic_frame, fg_color="transparent")
        self.wa_ok_btn = ctk.CTkButton(action_row, text="Decrypt batch",
                                       font=self.stfont, state="disabled",
                                       command=lambda: self._wa_run_batch())
        self.wa_keygrid = self._wa_build_keygrid(
            self.dynamic_frame,
            on_change=lambda n: self.wa_ok_btn.configure(state=("normal" if n == 64 else "disabled")),
        )
        self.wa_keygrid.widget.pack(anchor="center", padx=80, pady=4)

        action_row.pack(anchor="center", pady=10)
        self.wa_clear_btn = ctk.CTkButton(action_row, text="Clear", font=self.stfont,
                                          fg_color="#2E2E2E", text_color="#DCE4EE",
                                          command=lambda: self.wa_keygrid.clear())
        self.wa_clear_btn.grid(row=0, column=0, padx=(0, 10))
        self.wa_ok_btn.grid(row=0, column=1)
        self.wa_back_btn = ctk.CTkButton(action_row, text="Back", fg_color="#8c2c27", text_color="#DCE4EE",
                                        command=lambda: self.switch_menu("WaMenu"))
        self.wa_back_btn.grid(row=0, column=2, padx=(10, 0))

    def _wa_choose_folder(self):
        self.wa_folder_btn.configure(state="disabled")
        try:
            import crossfiledialog
            p = crossfiledialog.choose_folder()
        except Exception:
            p = ctk.filedialog.askdirectory()
        self.wa_folder_btn.configure(state="normal")
        if not p:
            return
        self.wa_input_folder = p
        self.wa_input_zip = None
        self.wa_src_text.configure(text=f"Folder:    {p}")

    def _wa_choose_zip(self):
        self.wa_zip_btn.configure(state="disabled")
        if platform.uname().system == 'Linux':
            try:
                import crossfiledialog
                p = crossfiledialog.open_file(filter="*.zip")
            except Exception:
                p = ctk.filedialog.askopenfilename(filetypes=[("ZIP", "*.zip")])
        else:
            p = ctk.filedialog.askopenfilename(filetypes=[("ZIP", "*.zip")])
        self.wa_zip_btn.configure(state="normal")
        if not p:
            return
        self.wa_input_zip = p
        self.wa_input_folder = None
        self.wa_src_text.configure(text=f"ZIP:    {os.path.basename(p)}")

    def _wa_run_batch(self):
        folder = self.wa_input_folder
        zp = self.wa_input_zip
        if not folder and not zp:
            self.text.configure(text="Select a folder or ZIP archive first.", height=60)
            return
        key_raw = self.wa_keygrid.get() if hasattr(self, "wa_keygrid") else ""
        try:
            key = wa_decrypt.normalize_hex_key(key_raw)
        except wa_decrypt.WaDecryptError as e:
            self.text.configure(text=str(e), height=60)
            return

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        outdir = Path.cwd() / f"WhatsApp_{ts}"

        self._wa_show_progress("Decrypting WhatsApp backups...")
        self.progress = ctk.CTkProgressBar(self.dynamic_frame, width=585, height=30, corner_radius=0,
                                           mode="determinate")
        self.progress.set(0)
        self.progress.pack()

        self._wa_batch_done = ctk.IntVar(self.dynamic_frame, 0)
        self._wa_batch_result = {"ok": False, "msg": "", "results": None, "report": None}

        def progress_cb(i, total, name):
            try:
                self.progress.set(i / max(total, 1))
                self.prog_text.configure(text=f"[{i}/{total}] {name}")
            except Exception:
                pass

        def worker():
            try:
                if folder:
                    results = wa_decrypt.decrypt_folder(Path(folder), key, outdir, progress_cb=progress_cb)
                else:
                    results = wa_decrypt.decrypt_zip(Path(zp), key, outdir, progress_cb=progress_cb)
                report = wa_decrypt.write_report(results, outdir / "WHATSAPP_REPORT.txt")
                self._wa_batch_result["ok"] = True
                self._wa_batch_result["results"] = results
                self._wa_batch_result["report"] = report
                for r in results:
                    self.wa_log(f"WA batch: {r.source} -> {r.output} ok={r.bytes_out > 0} sha={r.sha256_out}")
            except wa_decrypt.WaDecryptError as exc:
                self._wa_batch_result["msg"] = str(exc)
                self.wa_log(f"WA batch ERROR: {exc}")
            except Exception as exc:
                self._wa_batch_result["msg"] = f"Unexpected error: {exc}"
                self.wa_log(f"WA batch UNEXPECTED ERROR: {exc}")
            self._wa_batch_done.set(1)

        threading.Thread(target=worker, daemon=True).start()
        self.dynamic_frame.wait_variable(self._wa_batch_done)

        self.progress.pack_forget()
        self.prog_text.pack_forget()

        if self._wa_batch_result["ok"]:
            results = self._wa_batch_result["results"]
            ok = sum(1 for r in results if r.bytes_out > 0)
            err = len(results) - ok
            msg = (f"Batch complete.\n"
                   f"OK: {ok}   Failed: {err}\n"
                   f"Output: {outdir}\n"
                   f"Report: {self._wa_batch_result['report'].name}")
            self.text.configure(text=msg, height=80)
        else:
            self.text.configure(text=f"Failed: {self._wa_batch_result['msg']}", height=60)

        self._wa_show_back()
