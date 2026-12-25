#ifndef NORELAY_UI_H
#define NORELAY_UI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define UI_INPUT_MAX 1024

typedef struct {
    bool is_tty;
    bool raw_active;
    char prompt[64];
    char progress[128];
    char line[UI_INPUT_MAX];
    size_t len;
    int esc_state; /* 0 = normal, 1 = saw ESC, 2 = saw ESC [ */
    bool stdin_eof;
} ui_t;

/* Initialize terminal UI (enables non-canonical termios mode if stdin is a TTY). */
int  ui_init(ui_t *ui);

/* Restore original terminal settings. Safe to call multiple times. */
void ui_cleanup(ui_t *ui);

/* Update the prompt string (e.g. "peer> " or "> ") and redraw. */
void ui_set_prompt(ui_t *ui, const char *prompt);

/* Set or clear live transfer progress text (pass NULL or "" to clear). */
void ui_set_progress(ui_t *ui, const char *progress);

/* Print a formatted line without corrupting the active user input buffer. */
void ui_printf(ui_t *ui, const char *fmt, ...);

/* Redraw the prompt and current input buffer (TTY mode). */
void ui_redraw(ui_t *ui);

/* Read available bytes from STDIN_FILENO.
   Returns:
     1 if a complete line was placed in out_line (NUL-terminated, without \r/\n),
     0 if more input is needed,
    -1 on EOF / fatal stdin error. */
int  ui_handle_stdin(ui_t *ui, char *out_line, size_t out_size);

/* Print command help summary. */
void ui_print_help(ui_t *ui);

#endif /* NORELAY_UI_H */
