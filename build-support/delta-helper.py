"""GUI for reconstructing a signed installer without starting it."""
from pathlib import Path
import sys
import tkinter as tk
from tkinter import filedialog, messagebox

# Imported by PyInstaller with --paths tools/desktop-delta.
from delta import apply_patch


def trusted_key() -> Path:
    root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return root / "delta-trusted-key.pem"


def main() -> None:
    root = tk.Tk()
    root.withdraw()
    root.title("Clash Verge Diagnostics 增量更新")
    filters = [("Windows 安装包", "*.exe"), ("macOS 安装包", "*.dmg")]
    try:
        if not messagebox.askokcancel(
            "增量更新", "依次选上一个版本的完整安装包、下载的 .cvdelta 补丁和新文件的保存位置。\n"
            "工具会验证签名和文件，不会启动安装，也不会修改正在使用的程序。"
        ):
            return
        old = filedialog.askopenfilename(title="选择上一个版本的完整安装包", filetypes=filters)
        if not old:
            return
        ext = Path(old).suffix.lower()
        if ext not in {".exe", ".dmg"}:
            raise ValueError("只支持 .exe 和 .dmg 安装包。")
        patch = filedialog.askopenfilename(title="选择签名增量补丁", filetypes=[("增量补丁", "*.cvdelta")])
        if not patch:
            return
        out = filedialog.asksaveasfilename(
            title="保存重建的新安装包（请选择不存在的文件）",
            initialfile=f"Clash-Verge-Diagnostics-new{ext}",
            defaultextension=ext,
            filetypes=[("安装包", f"*{ext}")],
        )
        if not out:
            return
        if Path(out).suffix.lower() != ext:
            raise ValueError(f"新安装包后缀必须是 {ext}。")
        apply_patch(old, patch, trusted_key(), out)
        messagebox.showinfo("校验通过", "新安装包已保存，尚未运行安装。")
    except Exception as exc:
        messagebox.showerror(
            "未应用补丁", f"安装包未运行。请检查旧版本、补丁、保存位置，或下载完整安装包。\n\n{exc}"
        )
    finally:
        root.destroy()


if __name__ == "__main__":
    main()
