import tkinter as tk
from tkinter import filedialog, messagebox
import auth
import encryption
import os
import re
import threading
import queue
import time

class SecureVaultApp:
    def __init__(self, root):
        self.root = root
        self.root.title("SecureVault - File Encryption Tool")
        self.root.geometry("500x400")
        self.current_user = None
        self.root.bind('<Map>', self.on_map)
        self.show_login_screen()

    def on_map(self, event):
        self.root.update_idletasks()

    def show_login_screen(self):
        self.clear_screen()
        tk.Label(self.root, text="SecureVault - Login", font=("Arial", 24, "bold")).pack(pady=20)

        frame = tk.Frame(self.root)
        frame.pack(pady=20)

        tk.Label(frame, text="Username:", font=("Arial", 12)).grid(row=0, column=0, pady=5, sticky="e")
        self.username_entry = tk.Entry(frame, font=("Arial", 12))
        self.username_entry.grid(row=0, column=1, pady=5, padx=10)
        self.username_entry.bind('<Return>', lambda event: self.login())

        tk.Label(frame, text="Password:", font=("Arial", 12)).grid(row=1, column=0, pady=5, sticky="e")
        self.password_entry = tk.Entry(frame, show="*", font=("Arial", 12))
        self.password_entry.grid(row=1, column=1, pady=5, padx=10)
        self.password_entry.bind('<Return>', lambda event: self.login())

        self.show_password_login = False
        def toggle_password_login():
            self.show_password_login = not self.show_password_login
            self.password_entry.config(show="" if self.show_password_login else "*")
            toggle_btn.config(text="Hide" if self.show_password_login else "Show")
        toggle_btn = tk.Button(frame, text="Show", command=toggle_password_login, font=("Arial", 10), width=5)
        toggle_btn.grid(row=1, column=2, pady=5, padx=5)

        button_frame = tk.Frame(self.root)
        button_frame.pack(pady=20)

        tk.Button(button_frame, text="Login", command=self.login, font=("Arial", 12), width=10).grid(row=0, column=0, padx=10)
        tk.Button(button_frame, text="Go to Register", command=self.show_registration_screen, font=("Arial", 12), width=15).grid(row=0, column=1, padx=10)
        tk.Button(button_frame, text="Forgot Password", command=self.show_forgot_password_screen, font=("Arial", 12), width=15).grid(row=1, column=0, columnspan=2, pady=10)

    def show_registration_screen(self):
        self.clear_screen()
        tk.Label(self.root, text="SecureVault - Register", font=("Arial", 24, "bold")).pack(pady=20)

        frame = tk.Frame(self.root)
        frame.pack(pady=20)

        tk.Label(frame, text="Username:", font=("Arial", 12)).grid(row=0, column=0, pady=5, sticky="e")
        self.username_entry = tk.Entry(frame, font=("Arial", 12))
        self.username_entry.grid(row=0, column=1, pady=5, padx=10)

        tk.Label(frame, text="Password:", font=("Arial", 12)).grid(row=1, column=0, pady=5, sticky="e")
        self.password_entry = tk.Entry(frame, show="*", font=("Arial", 12))
        self.password_entry.grid(row=1, column=1, pady=5, padx=10)
        self.password_entry.bind('<KeyRelease>', lambda event: self.update_password_strength(self.password_entry))

        self.show_password_register = False
        def toggle_password_register():
            self.show_password_register = not self.show_password_register
            self.password_entry.config(show="" if self.show_password_register else "*")
            toggle_btn.config(text="Hide" if self.show_password_register else "Show")
        toggle_btn = tk.Button(frame, text="Show", command=toggle_password_register, font=("Arial", 10))
        toggle_btn.grid(row=1, column=2, pady=5, padx=5)

        tk.Label(frame, text="Security Question:", font=("Arial", 12)).grid(row=2, column=0, pady=5, sticky="e")
        self.security_question_entry = tk.Entry(frame, font=("Arial", 12))
        self.security_question_entry.grid(row=2, column=1, pady=5, padx=10)

        tk.Label(frame, text="Security Answer:", font=("Arial", 12)).grid(row=3, column=0, pady=5, sticky="e")
        self.security_answer_entry = tk.Entry(frame, show="*", font=("Arial", 12))
        self.security_answer_entry.grid(row=3, column=1, pady=5, padx=10)

        self.show_answer_register = False
        def toggle_answer_register():
            self.show_answer_register = not self.show_answer_register
            self.security_answer_entry.config(show="" if self.show_answer_register else "*")
            toggle_answer_btn.config(text="Hide" if self.show_answer_register else "Show")
        toggle_answer_btn = tk.Button(frame, text="Show", command=toggle_answer_register, font=("Arial", 10))
        toggle_answer_btn.grid(row=3, column=2, pady=5, padx=5)

        # Password strength indicator
        self.strength_label = tk.Label(frame, text="Password Strength: ", font=("Arial", 10))
        self.strength_label.grid(row=4, column=0, columnspan=2, pady=5)

        self.strength_bar = tk.Canvas(frame, width=200, height=20, bg="white", relief="sunken")
        self.strength_bar.grid(row=5, column=0, columnspan=2, pady=5)

        button_frame = tk.Frame(self.root)
        button_frame.pack(pady=20)

        tk.Button(button_frame, text="Register", command=self.register, font=("Arial", 12), width=10).grid(row=0, column=0, padx=10)
        tk.Button(button_frame, text="Go to Login", command=self.show_login_screen, font=("Arial", 12), width=15).grid(row=0, column=1, padx=10)

    def login(self):
        username = self.username_entry.get()
        password = self.password_entry.get()
        if not username or not password:
            messagebox.showerror("Error", "Please enter both username and password")
            return
        success, message = auth.login(username, password)
        if success:
            self.current_user = username
            self.show_main_screen()
        else:
            messagebox.showerror("Error", message)

    def register(self):
        username = self.username_entry.get()
        password = self.password_entry.get()
        security_question = self.security_question_entry.get()
        security_answer = self.security_answer_entry.get()
        if not username or not password or not security_question or not security_answer:
            messagebox.showerror("Error", "Please fill in all fields")
            return
        success, message = auth.register(username, password, security_question, security_answer)
        if success:
            messagebox.showinfo("Success", message)
        else:
            messagebox.showerror("Error", message)

    def show_main_screen(self):
        self.clear_screen()
        tk.Label(self.root, text=f"Welcome, {self.current_user}!", font=("Arial", 18)).pack(pady=20)

        button_frame = tk.Frame(self.root)
        button_frame.pack(pady=20)

        tk.Button(button_frame, text="Encrypt File", command=self.encrypt_file, font=("Arial", 12), width=15, height=2).grid(row=0, column=0, padx=10, pady=10)
        tk.Button(button_frame, text="Decrypt File", command=self.decrypt_file, font=("Arial", 12), width=15, height=2).grid(row=0, column=1, padx=10, pady=10)
        tk.Button(button_frame, text="View Encrypted Files", command=self.view_encrypted_files, font=("Arial", 12), width=15, height=2).grid(row=1, column=0, padx=10, pady=10)
        tk.Button(button_frame, text="Logout", command=self.logout, font=("Arial", 12), width=15, height=2).grid(row=1, column=1, padx=10, pady=10)

    def encrypt_file(self):
        file_path = filedialog.askopenfilename(title="Select file to encrypt")
        if file_path:
            if not os.path.exists(file_path):
                messagebox.showerror("Error", "File not found")
                return
            if file_path.endswith('.enc'):
                messagebox.showerror("Error", "File is already encrypted")
                return
            enc_type = self.select_encryption_type()
            if enc_type is not None:
                password = self.get_password("Enter encryption password:")
                if password:
                    self.show_progress_window("Encrypting file...")
                    threading.Thread(target=self.perform_encryption, args=(file_path, password, enc_type), daemon=True).start()

    def decrypt_file(self):
        file_path = filedialog.askopenfilename(title="Select file to decrypt", filetypes=[("Encrypted files", "*.enc")])
        if file_path:
            if not os.path.exists(file_path):
                messagebox.showerror("Error", "File not found")
                return
            if not file_path.endswith('.enc'):
                messagebox.showerror("Error", "File is not encrypted")
                return
            password = self.get_password("Enter decryption password:")
            if password:
                self.show_progress_window("Decrypting file...")
                threading.Thread(target=self.perform_decryption, args=(file_path, password), daemon=True).start()

    def view_encrypted_files(self):
        enc_files = [f for f in os.listdir('.') if f.endswith('.enc')]
        if not enc_files:
            messagebox.showinfo("Info", "No encrypted files found in the current directory")
            return

        view_window = tk.Toplevel(self.root)
        view_window.title("Encrypted Files")
        view_window.geometry("400x300")

        tk.Label(view_window, text="Encrypted Files:", font=("Arial", 14)).pack(pady=10)

        listbox = tk.Listbox(view_window, font=("Arial", 10))
        listbox.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        for file in enc_files:
            listbox.insert(tk.END, file)

        tk.Button(view_window, text="Close", command=view_window.destroy).pack(pady=10)

    def get_password(self, prompt):
        password_window = tk.Toplevel(self.root)
        password_window.title("Password")
        password_window.geometry("350x150")

        tk.Label(password_window, text=prompt, font=("Arial", 12)).pack(pady=10)
        password_entry = tk.Entry(password_window, show="*", font=("Arial", 12))
        password_entry.pack()

        result = [None]

        def submit():
            pwd = password_entry.get()
            if pwd:
                result[0] = pwd
                password_window.destroy()
            else:
                messagebox.showerror("Error", "Password cannot be empty")

        tk.Button(password_window, text="Submit", command=submit, font=("Arial", 12)).pack(pady=10)
        password_window.wait_window()
        return result[0]

    def select_encryption_type(self):
        enc_window = tk.Toplevel(self.root)
        enc_window.title("Select Encryption Type")
        enc_window.geometry("300x200")

        tk.Label(enc_window, text="Choose encryption method:", font=("Arial", 12)).pack(pady=10)

        enc_var = tk.IntVar(value=0)

        tk.Radiobutton(enc_window, text="AES-CBC (Default)", variable=enc_var, value=0, font=("Arial", 10)).pack(anchor="w", padx=20)
        tk.Radiobutton(enc_window, text="AES-GCM (Authenticated)", variable=enc_var, value=1, font=("Arial", 10)).pack(anchor="w", padx=20)
        tk.Radiobutton(enc_window, text="ChaCha20 (Fast)", variable=enc_var, value=2, font=("Arial", 10)).pack(anchor="w", padx=20)

        result = [None]

        def select():
            result[0] = enc_var.get()
            enc_window.destroy()

        tk.Button(enc_window, text="Select", command=select, font=("Arial", 12)).pack(pady=10)
        enc_window.wait_window()
        return result[0]

    def update_password_strength(self, entry):
        password = entry.get()
        strength = self.check_password_strength(password)
        self.strength_label.config(text=f"Password Strength: {strength[0]}")
        self.update_strength_bar(strength[1])

    def check_password_strength(self, password):
        score = 0
        if len(password) >= 8:
            score += 1
        if re.search(r'[a-z]', password):
            score += 1
        if re.search(r'[A-Z]', password):
            score += 1
        if re.search(r'\d', password):
            score += 1
        if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            score += 1

        if score <= 2:
            return "Weak", "red"
        elif score <= 4:
            return "Medium", "yellow"
        else:
            return "Strong", "green"

    def update_strength_bar(self, color):
        self.strength_bar.delete("all")
        if color == "red":
            self.strength_bar.create_rectangle(0, 0, 67, 20, fill=color)
        elif color == "yellow":
            self.strength_bar.create_rectangle(0, 0, 134, 20, fill=color)
        elif color == "green":
            self.strength_bar.create_rectangle(0, 0, 200, 20, fill=color)

    def show_forgot_password_screen(self):
        self.clear_screen()
        tk.Label(self.root, text="SecureVault - Forgot Password", font=("Arial", 24, "bold")).pack(pady=20)

        frame = tk.Frame(self.root)
        frame.pack(pady=20)

        tk.Label(frame, text="Username:", font=("Arial", 12)).grid(row=0, column=0, pady=5, sticky="e")
        self.username_entry = tk.Entry(frame, font=("Arial", 12))
        self.username_entry.grid(row=0, column=1, pady=5, padx=10)

        self.question_label = tk.Label(frame, text="", font=("Arial", 12), fg="blue")
        self.question_label.grid(row=1, column=0, columnspan=2, pady=5)

        tk.Label(frame, text="Security Answer:", font=("Arial", 12)).grid(row=2, column=0, pady=5, sticky="e")
        self.security_answer_entry = tk.Entry(frame, show="*", font=("Arial", 12), state="disabled")
        self.security_answer_entry.grid(row=2, column=1, pady=5, padx=10)

        tk.Label(frame, text="New Password:", font=("Arial", 12)).grid(row=3, column=0, pady=5, sticky="e")
        self.new_password_entry = tk.Entry(frame, show="*", font=("Arial", 12), state="disabled")
        self.new_password_entry.grid(row=3, column=1, pady=5, padx=10)
        self.new_password_entry.bind('<KeyRelease>', lambda event: self.update_password_strength(self.new_password_entry))

        # Password strength indicator
        self.strength_label = tk.Label(frame, text="Password Strength: ", font=("Arial", 10))
        self.strength_label.grid(row=4, column=0, columnspan=2, pady=5)

        self.strength_bar = tk.Canvas(frame, width=200, height=20, bg="white", relief="sunken")
        self.strength_bar.grid(row=5, column=0, columnspan=2, pady=5)

        button_frame = tk.Frame(self.root)
        button_frame.pack(pady=20)

        tk.Button(button_frame, text="Get Question", command=self.get_question, font=("Arial", 12), width=15).grid(row=0, column=0, padx=10)
        tk.Button(button_frame, text="Reset Password", command=self.reset_password, font=("Arial", 12), width=15, state="disabled").grid(row=0, column=1, padx=10)
        tk.Button(button_frame, text="Back to Login", command=self.show_login_screen, font=("Arial", 12), width=15).grid(row=1, column=0, columnspan=2, pady=10)

        self.reset_button = button_frame.grid_slaves(row=0, column=1)[0]  # Reference to reset button

    def get_question(self):
        username = self.username_entry.get()
        if not username:
            messagebox.showerror("Error", "Please enter username")
            return
        question = auth.get_security_question(username)
        if question:
            self.question_label.config(text=f"Question: {question}")
            self.security_answer_entry.config(state="normal")
            self.new_password_entry.config(state="normal")
            self.reset_button.config(state="normal")
        else:
            messagebox.showerror("Error", "User not found")

    def reset_password(self):
        username = self.username_entry.get()
        security_answer = self.security_answer_entry.get()
        new_password = self.new_password_entry.get()
        if not username or not security_answer or not new_password:
            messagebox.showerror("Error", "Please fill in all fields")
            return
        success, message = auth.reset_password(username, security_answer, new_password)
        if success:
            messagebox.showinfo("Success", message)
            self.show_login_screen()
        else:
            messagebox.showerror("Error", message)

    def logout(self):
        self.current_user = None
        self.show_login_screen()

    def show_progress_window(self, operation):
        self.progress_window = tk.Toplevel(self.root)
        self.progress_window.title("Progress")
        self.progress_window.geometry("300x200")
        self.progress_window.resizable(False, False)

        self.operation_label = tk.Label(self.progress_window, text=operation, font=("Arial", 14))
        self.operation_label.pack(pady=10)

        self.progress_bar = tk.Canvas(self.progress_window, width=250, height=20, bg="white", relief="sunken")
        self.progress_bar.pack(pady=10)

        self.progress_label = tk.Label(self.progress_window, text="0%", font=("Arial", 12))
        self.progress_label.pack(pady=5)

        self.time_label = tk.Label(self.progress_window, text="Estimated time: Calculating...", font=("Arial", 10))
        self.time_label.pack(pady=5)

        self.start_time = time.time()

    def perform_encryption(self, file_path, password, enc_type):
        start_time = time.time()
        original_size = os.path.getsize(file_path)  # Get size before encryption deletes the file
        def progress_callback(progress):
            self.root.after(0, lambda: self.update_progress(progress))

        try:
            encrypted_path = encryption.encrypt_file(file_path, password, enc_type, self.current_user, progress_callback)
            end_time = time.time()
            time_taken = end_time - start_time
            self.root.after(0, lambda: self.show_encryption_summary(file_path, encrypted_path, time_taken, original_size, enc_type))
        except Exception as e:
            self.root.after(0, lambda: self.close_progress_and_show_error("Encryption failed. Please check if the file is accessible and try again."))

    def show_encryption_summary(self, original_path, encrypted_path, time_taken, original_size, enc_type):
        if hasattr(self, 'progress_window') and self.progress_window.winfo_exists():
            self.progress_window.destroy()

        summary_window = tk.Toplevel(self.root)
        summary_window.title("Encryption Summary")
        summary_window.geometry("400x300")

        tk.Label(summary_window, text="Encryption Summary", font=("Arial", 16, "bold")).pack(pady=10)

        frame = tk.Frame(summary_window)
        frame.pack(pady=10)

        enc_names = ["AES-CBC", "AES-GCM", "ChaCha20"]
        enc_name = enc_names[enc_type] if enc_type < len(enc_names) else "Unknown"

        tk.Label(frame, text=f"File Name: {os.path.basename(original_path)}", font=("Arial", 12)).pack(anchor="w")
        tk.Label(frame, text=f"Encryption Type: {enc_name}", font=("Arial", 12)).pack(anchor="w")
        encrypted_size = os.path.getsize(encrypted_path)
        tk.Label(frame, text=f"Original Size: {self.format_size(original_size)}", font=("Arial", 12)).pack(anchor="w")
        tk.Label(frame, text=f"Encrypted Size: {self.format_size(encrypted_size)}", font=("Arial", 12)).pack(anchor="w")
        tk.Label(frame, text=f"Time Taken: {time_taken:.2f} seconds", font=("Arial", 12)).pack(anchor="w")

        tk.Button(summary_window, text="OK", command=summary_window.destroy, font=("Arial", 12)).pack(pady=10)

    def format_size(self, size):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size < 1024.0:
                return f"{size:.2f} {unit}"
            size /= 1024.0
        return f"{size:.2f} TB"

    def perform_decryption(self, file_path, password):
        def progress_callback(progress):
            self.root.after(0, lambda: self.update_progress(progress))

        try:
            decrypted_path = encryption.decrypt_file(file_path, password, self.current_user, progress_callback)
            self.root.after(0, lambda: self.close_progress_and_show_success(f"File decrypted successfully!\nDecrypted file: {os.path.basename(decrypted_path)}"))
        except Exception as e:
            self.root.after(0, lambda: self.close_progress_and_show_error("Decryption failed. Please check your password or ensure the file is not corrupted."))

    def close_progress_and_show_success(self, message):
        if hasattr(self, 'progress_window') and self.progress_window.winfo_exists():
            self.progress_window.destroy()
        messagebox.showinfo("Success", message)

    def close_progress_and_show_error(self, message):
        if hasattr(self, 'progress_window') and self.progress_window.winfo_exists():
            self.progress_window.destroy()
        messagebox.showerror("Error", message)

    def update_progress(self, progress):
        self.progress_bar.delete("all")
        fill_width = int((progress / 100) * 250)
        self.progress_bar.create_rectangle(0, 0, fill_width, 20, fill="blue")
        self.progress_label.config(text=f"{int(progress)}%")
        elapsed_time = time.time() - self.start_time
        if progress > 0:
            estimated_total_time = elapsed_time / (progress / 100)
            remaining_time = estimated_total_time - elapsed_time
            if remaining_time > 0:
                minutes = int(remaining_time // 60)
                seconds = int(remaining_time % 60)
                if minutes > 0:
                    self.time_label.config(text=f"Estimated time remaining: {minutes}m {seconds}s")
                else:
                    self.time_label.config(text=f"Estimated time remaining: {seconds}s")
            else:
                self.time_label.config(text="Almost done...")
        else:
            self.time_label.config(text="Calculating...")
        # Update operation label based on progress
        if progress < 100:
            self.operation_label.config(text="Encrypting file...")
        else:
            self.operation_label.config(text="Encryption complete!")

    def clear_screen(self):
        for widget in self.root.winfo_children():
            widget.destroy()

if __name__ == "__main__":
    root = tk.Tk()
    app = SecureVaultApp(root)
    root.mainloop()
