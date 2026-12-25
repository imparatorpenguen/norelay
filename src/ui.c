#define _POSIX_C_SOURCE 200809L

#include "ui.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static struct termios g_orig_termios;
static bool g_have_orig_termios = false;

static void write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return;
        }
        off += (size_t)n;
    }
}

int ui_init(ui_t *ui) {
    memset(ui, 0, sizeof(*ui));
    snprintf(ui->prompt, sizeof(ui->prompt), "> ");
    ui->is_tty = (isatty(STDIN_FILENO) == 1 && isatty(STDOUT_FILENO) == 1);

    if (ui->is_tty) {
        if (tcgetattr(STDIN_FILENO, &g_orig_termios) == 0) {
            g_have_orig_termios = true;
            struct termios raw = g_orig_termios;
            raw.c_lflag &= (tcflag_t)~(ICANON | ECHO);
            raw.c_cc[VMIN]  = 1;
            raw.c_cc[VTIME] = 0;
            if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) == 0) {
                ui->raw_active = true;
            }
        }
    }
    return 0;
}

void ui_cleanup(ui_t *ui) {
    if (ui && ui->is_tty) {
        write_all(STDOUT_FILENO, "\r\033[K", 4);
    }
    if (g_have_orig_termios) {
        tcsetattr(STDIN_FILENO, TCSANOW, &g_orig_termios);
        g_have_orig_termios = false;
    }
    if (ui) {
        ui->raw_active = false;
    }
}

void ui_redraw(ui_t *ui) {
    if (!ui->is_tty) {
        return;
    }
    char buf[UI_INPUT_MAX + 256];
    int n;
    if (ui->progress[0] != '\0') {
        n = snprintf(buf, sizeof(buf), "\r\033[K[%s] %s%s",
                     ui->progress, ui->prompt, ui->line);
    } else {
        n = snprintf(buf, sizeof(buf), "\r\033[K%s%s",
                     ui->prompt, ui->line);
    }
    if (n > 0) {
        size_t len = (size_t)n;
        if (len >= sizeof(buf)) len = sizeof(buf) - 1;
        write_all(STDOUT_FILENO, buf, len);
    }
}

void ui_set_prompt(ui_t *ui, const char *prompt) {
    snprintf(ui->prompt, sizeof(ui->prompt), "%s", prompt ? prompt : "> ");
    ui_redraw(ui);
}

void ui_set_progress(ui_t *ui, const char *progress) {
    if (!progress || progress[0] == '\0') {
        if (ui->progress[0] != '\0') {
            ui->progress[0] = '\0';
            ui_redraw(ui);
        }
        return;
    }
    snprintf(ui->progress, sizeof(ui->progress), "%s", progress);
    ui_redraw(ui);
}

void ui_printf(ui_t *ui, const char *fmt, ...) {
    char msg[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    size_t len = (size_t)n;
    if (len >= sizeof(msg)) {
        len = sizeof(msg) - 1;
    }

    if (ui->is_tty) {
        write_all(STDOUT_FILENO, "\r\033[K", 4);
        write_all(STDOUT_FILENO, msg, len);
        write_all(STDOUT_FILENO, "\n", 1);
        ui_redraw(ui);
    } else {
        write_all(STDOUT_FILENO, msg, len);
        write_all(STDOUT_FILENO, "\n", 1);
    }
}

int ui_handle_stdin(ui_t *ui, char *out_line, size_t out_size) {
    /* Read 1 byte at a time so we never swallow multiple lines from a pipe
       before main loop processes each command in order. */
    unsigned char ch = 0;
    ssize_t n = read(STDIN_FILENO, &ch, 1);
    if (n == 0) {
        ui->stdin_eof = true;
        if (ui->len > 0) {
            size_t copy = ui->len < out_size - 1 ? ui->len : out_size - 1;
            memcpy(out_line, ui->line, copy);
            out_line[copy] = '\0';
            ui->len = 0;
            ui->line[0] = '\0';
            return 1;
        }
        return -1;
    }
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN) {
            return 0;
        }
        ui->stdin_eof = true;
        return -1;
    }

    if (!ui->is_tty) {
        if (ch == '\r') {
            return 0;
        }
        if (ch == '\n') {
            size_t copy = ui->len < out_size - 1 ? ui->len : out_size - 1;
            memcpy(out_line, ui->line, copy);
            out_line[copy] = '\0';
            ui->len = 0;
            ui->line[0] = '\0';
            return 1;
        }
        if (ui->len + 1 < UI_INPUT_MAX) {
            ui->line[ui->len++] = (char)ch;
            ui->line[ui->len] = '\0';
        }
        return 0;
    }

    /* TTY mode: handle ANSI escape sequences cleanly */
    if (ui->esc_state == 1) {
        if (ch == '[' || ch == 'O') {
            ui->esc_state = 2;
        } else {
            ui->esc_state = 0;
        }
        return 0;
    }
    if (ui->esc_state == 2) {
        if (ch >= 0x40 && ch <= 0x7E) {
            ui->esc_state = 0;
        }
        return 0;
    }
    if (ch == 0x1B) { /* ESC */
        ui->esc_state = 1;
        return 0;
    }

    /* Enter */
    if (ch == '\r' || ch == '\n') {
        size_t copy = ui->len < out_size - 1 ? ui->len : out_size - 1;
        memcpy(out_line, ui->line, copy);
        out_line[copy] = '\0';
        ui->len = 0;
        ui->line[0] = '\0';
        write_all(STDOUT_FILENO, "\r\033[K", 4);
        ui_redraw(ui);
        return 1;
    }

    /* Ctrl+D on empty line -> /quit */
    if (ch == 0x04 && ui->len == 0) {
        snprintf(out_line, out_size, "/quit");
        return 1;
    }

    /* Backspace / DEL */
    if (ch == 0x7F || ch == 0x08) {
        if (ui->len > 0) {
            /* Step back over UTF-8 continuation bytes */
            while (ui->len > 0 && (((unsigned char)ui->line[ui->len - 1] & 0xC0U) == 0x80U)) {
                ui->len--;
            }
            if (ui->len > 0) {
                ui->len--;
            }
            ui->line[ui->len] = '\0';
            ui_redraw(ui);
        }
        return 0;
    }

    /* Ctrl+U: clear input line */
    if (ch == 0x15) {
        ui->len = 0;
        ui->line[0] = '\0';
        ui_redraw(ui);
        return 0;
    }

    /* Ctrl+W: delete last word */
    if (ch == 0x17) {
        while (ui->len > 0 && ui->line[ui->len - 1] == ' ') {
            ui->len--;
        }
        while (ui->len > 0 && ui->line[ui->len - 1] != ' ') {
            ui->len--;
        }
        ui->line[ui->len] = '\0';
        ui_redraw(ui);
        return 0;
    }

    /* Printable ASCII or UTF-8 bytes */
    if (ch >= 0x20) {
        if (ui->len + 1 < UI_INPUT_MAX) {
            ui->line[ui->len++] = (char)ch;
            ui->line[ui->len] = '\0';
            ui_redraw(ui);
        }
    }
    return 0;
}

void ui_print_help(ui_t *ui) {
    ui_printf(ui, "Commands:");
    ui_printf(ui, "  /send <path>    Offer a file for transfer to the connected peer");
    ui_printf(ui, "  /accept         Accept a pending incoming file transfer");
    ui_printf(ui, "  /reject         Reject a pending incoming file transfer");
    ui_printf(ui, "  /history [N]    Show last N messages (default 20)");
    ui_printf(ui, "  /files [N]      Show last N file transfers (default 20)");
    ui_printf(ui, "  /status         Show connection status and packet statistics");
    ui_printf(ui, "  /help           Show this command summary");
    ui_printf(ui, "  /quit           Send BYE, close session cleanly, and exit");
}
