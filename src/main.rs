mod add;
mod config;
mod otp;

use config::Entry;
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute, queue,
    style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor},
    terminal::{self, ClearType},
};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const USAGE: &str = "\
Usage: totp [options] [FILE.ini]
       totp --add <IMAGE | 'otpauth://...'> [FILE.ini]

Shows a live table of TOTP codes.
Default file: ~/.config/totp/totp.ini

Options:
  -1, --once   print the table once and exit (default when output is not a terminal)
  --add X      add to the file an entry read from a QR code image (PNG/JPEG, full
               screenshot or crop) or from an otpauth:// URI (in quotes); Google
               Authenticator exports with several accounts work too
  -h, --help   show this help

Keys: ↑/↓ or j/k select · Enter/c/space copy · 1-9 copy row N · q/Esc/Ctrl-C quit";

const MAX_ISSUER: usize = 20;
const MAX_USER: usize = 32;

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Current code and seconds left for an entry.
fn current(e: &Entry, now: u64) -> Result<(String, u64), &str> {
    match &e.key {
        Ok(k) => Ok((
            otp::totp(e.algorithm, k, now, e.period, e.digits),
            e.period - now % e.period,
        )),
        Err(err) => Err(err.as_str()),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

struct Widths {
    issuer: usize,
    user: usize,
    code: usize,
}

fn widths(entries: &[Entry]) -> Widths {
    let col = |f: &dyn Fn(&Entry) -> usize, min: usize, max: usize| {
        entries.iter().map(f).max().unwrap_or(0).clamp(min, max)
    };
    Widths {
        issuer: col(&|e| e.issuer.chars().count(), 6, MAX_ISSUER),
        user: col(&|e| e.user.chars().count(), 4, MAX_USER),
        code: col(&|e| e.digits as usize, 6, 10),
    }
}

fn print_once(entries: &[Entry]) {
    let w = widths(entries);
    let now = unix_now();
    println!(
        "{:<iw$}  {:<uw$}  {:<cw$}  SEC",
        "ISSUER",
        "USER",
        "CODE",
        iw = w.issuer,
        uw = w.user,
        cw = w.code
    );
    for e in entries {
        let (code, secs) = match current(e, now) {
            Ok((c, s)) => (c, s.to_string()),
            Err(_) => ("ERROR".into(), "-".into()),
        };
        println!(
            "{:<iw$}  {:<uw$}  {:<cw$}  {:>3}",
            truncate(&e.issuer, w.issuer),
            truncate(&e.user, w.user),
            code,
            secs,
            iw = w.issuer,
            uw = w.user,
            cw = w.code
        );
    }
}

/// Clears the rest of the line and moves to the next one.
fn newline(out: &mut impl Write, line: &mut u16) -> io::Result<()> {
    queue!(out, terminal::Clear(ClearType::UntilNewLine), ResetColor)?;
    *line += 1;
    queue!(out, cursor::MoveTo(0, *line))
}

/// Restores the terminal even on error or panic.
struct TermGuard;

impl TermGuard {
    fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        execute!(io::stdout(), terminal::EnterAlternateScreen, cursor::Hide)?;
        Ok(TermGuard)
    }
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), cursor::Show, terminal::LeaveAlternateScreen);
        let _ = terminal::disable_raw_mode();
    }
}

struct App {
    entries: Vec<Entry>,
    selected: usize,
    status: Option<(String, Color, Instant)>,
    warning: Option<String>,
    clipboard: Option<arboard::Clipboard>,
}

impl App {
    fn set_status(&mut self, msg: String, color: Color) {
        self.status = Some((msg, color, Instant::now()));
    }

    fn copy(&mut self, idx: usize) {
        let Some(e) = self.entries.get(idx) else { return };
        self.selected = idx;
        let (code, secs) = match current(e, unix_now()) {
            Ok(v) => v,
            Err(err) => {
                let msg = format!("{}: {err}", e.issuer);
                self.set_status(msg, Color::Red);
                return;
            }
        };
        let label = if e.user.is_empty() {
            e.issuer.clone()
        } else {
            format!("{} ({})", e.issuer, e.user)
        };
        if self.clipboard.is_none() {
            match arboard::Clipboard::new() {
                Ok(c) => self.clipboard = Some(c),
                Err(err) => {
                    self.set_status(format!("clipboard unavailable: {err}"), Color::Red);
                    return;
                }
            }
        }
        let result = self.clipboard.as_mut().unwrap().set_text(code);
        match result {
            Ok(()) => self.set_status(
                format!("✓ copied {label} · valid for {secs}s"),
                if secs <= 5 { Color::Yellow } else { Color::Green },
            ),
            Err(err) => self.set_status(format!("copy failed: {err}"), Color::Red),
        }
    }

    /// Handles a key press; returns false to quit.
    fn handle_key(&mut self, k: KeyEvent) -> bool {
        if k.kind == KeyEventKind::Release {
            return true;
        }
        let n = self.entries.len();
        match k.code {
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return false,
            KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => return false,
            KeyCode::Up | KeyCode::Char('k') if n > 0 => self.selected = (self.selected + n - 1) % n,
            KeyCode::Down | KeyCode::Char('j') if n > 0 => self.selected = (self.selected + 1) % n,
            KeyCode::Home | KeyCode::Char('g') => self.selected = 0,
            KeyCode::End | KeyCode::Char('G') => self.selected = n.saturating_sub(1),
            KeyCode::Enter | KeyCode::Char('c') | KeyCode::Char(' ') => self.copy(self.selected),
            KeyCode::Char(d @ '1'..='9') => self.copy(d as usize - '1' as usize),
            _ => {}
        }
        true
    }

    fn draw(&mut self, out: &mut impl Write) -> io::Result<()> {
        let (cols, rows) = terminal::size()?;
        let cols = cols as usize;
        let now = unix_now();
        let w = widths(&self.entries);

        if let Some((_, _, t)) = &self.status {
            if t.elapsed() > Duration::from_secs(4) {
                self.status = None;
            }
        }

        queue!(out, cursor::MoveTo(0, 0))?;
        let mut line = 0u16;

        // Column headers.
        let header = format!(
            "  # {:<iw$}  {:<uw$}  {:<cw$}  SEC",
            "ISSUER",
            "USER",
            "CODE",
            iw = w.issuer,
            uw = w.user,
            cw = w.code
        );
        queue!(
            out,
            SetAttribute(Attribute::Bold),
            SetForegroundColor(Color::DarkGrey),
            Print(truncate(&header, cols)),
            SetAttribute(Attribute::Reset)
        )?;
        newline(out, &mut line)?;

        // Room for the header and 2 footer lines.
        let visible = (rows as usize).saturating_sub(3).max(1);
        let first = self.selected.saturating_sub(visible - 1);

        for (i, e) in self.entries.iter().enumerate().skip(first).take(visible) {
            let sel = i == self.selected;
            let num = if i < 9 { format!("{}", i + 1) } else { " ".into() };
            let left = format!(
                "{}{} {:<iw$}  {:<uw$}  ",
                if sel { "▶" } else { " " },
                num,
                truncate(&e.issuer, w.issuer),
                truncate(&e.user, w.user),
                iw = w.issuer,
                uw = w.user
            );
            let mut budget = cols;
            let left = truncate(&left, budget);
            budget -= left.chars().count();
            if sel {
                queue!(out, SetAttribute(Attribute::Reverse))?;
            }
            queue!(out, Print(&left), SetAttribute(Attribute::Reset))?;

            match current(e, now) {
                Ok((code, secs)) => {
                    let color = match secs {
                        0..=5 => Color::Red,
                        6..=10 => Color::Yellow,
                        _ => Color::Green,
                    };
                    let code_s = truncate(&format!("{:<cw$}  ", code, cw = w.code), budget);
                    budget -= code_s.chars().count();
                    let bar_len = 6usize;
                    let filled = ((secs as usize * bar_len) + e.period as usize - 1) / e.period as usize;
                    let sec_s = truncate(
                        &format!("{:>2}s {}{}", secs, "■".repeat(filled), "·".repeat(bar_len - filled)),
                        budget,
                    );
                    queue!(
                        out,
                        SetAttribute(Attribute::Bold),
                        SetForegroundColor(Color::Cyan),
                        Print(code_s),
                        SetAttribute(Attribute::Reset),
                        SetForegroundColor(color),
                        Print(sec_s)
                    )?;
                }
                Err(_) => {
                    queue!(
                        out,
                        SetForegroundColor(Color::Red),
                        Print(truncate("ERROR", budget))
                    )?;
                }
            }
            newline(out, &mut line)?;
        }

        if self.entries.is_empty() {
            queue!(out, SetForegroundColor(Color::Yellow), Print("  no sections in the configuration file"))?;
            newline(out, &mut line)?;
        }

        // Status line: recent message, error of the selected row or permission warning.
        let sel_err = self
            .entries
            .get(self.selected)
            .and_then(|e| e.key.as_ref().err().map(|err| format!("{}: {err}", e.issuer)));
        let (msg, color) = if let Some((m, c, _)) = &self.status {
            (m.clone(), *c)
        } else if let Some(err) = sel_err {
            (err, Color::Red)
        } else if let Some(w) = &self.warning {
            (w.clone(), Color::Yellow)
        } else {
            (String::new(), Color::Reset)
        };
        queue!(out, SetForegroundColor(color), Print(truncate(&msg, cols)))?;
        newline(out, &mut line)?;
        queue!(
            out,
            SetForegroundColor(Color::DarkGrey),
            Print(truncate("↑↓ select · ⏎/c copy · 1-9 copy row · q quit", cols))
        )?;
        queue!(out, terminal::Clear(ClearType::FromCursorDown), ResetColor)?;
        out.flush()
    }
}

fn run(app: &mut App) -> io::Result<()> {
    let _guard = TermGuard::enter()?;
    let mut out = io::BufWriter::new(io::stdout());
    loop {
        app.draw(&mut out)?;
        // Redraw at least 4 times a second, or right after an event.
        if event::poll(Duration::from_millis(250))? {
            match event::read()? {
                Event::Key(k) => {
                    if !app.handle_key(k) {
                        return Ok(());
                    }
                }
                Event::Resize(..) => queue!(out, terminal::Clear(ClearType::All))?,
                _ => {}
            }
        }
    }
}

fn run_add(source: &str, path: &std::path::Path) -> ExitCode {
    let report = match add::add(source, path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("could not add: {err}");
            return ExitCode::FAILURE;
        }
    };
    for a in &report.added {
        let account = &a.account;
        let label = if account.user.is_empty() {
            account.issuer.clone()
        } else {
            format!("{} ({})", account.issuer, account.user)
        };
        if a.written {
            println!("✓ added {label} to {}", path.display());
        } else {
            println!("{label}: secret already in {}, nothing changed", path.display());
        }
        let (code, secs) = account.code(unix_now());
        println!("  current code: {code} (valid for {secs}s)");
    }
    for note in &report.notes {
        eprintln!("{note}");
    }
    if let Some(w) = config::permission_warning(path) {
        eprintln!("{w}");
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut once = false;
    let mut path: Option<PathBuf> = None;
    let mut source: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-1" | "--once" => once = true,
            "--add" => match args.next() {
                Some(s) => source = Some(s),
                None => {
                    eprintln!("--add needs an image or an otpauth:// URI\n\n{USAGE}");
                    return ExitCode::from(2);
                }
            },
            s if s.starts_with('-') => {
                eprintln!("unknown option: {s}\n\n{USAGE}");
                return ExitCode::from(2);
            }
            s => path = Some(PathBuf::from(s)),
        }
    }

    let Some(path) = path.or_else(config::default_path) else {
        eprintln!("cannot find the home directory");
        return ExitCode::FAILURE;
    };
    if let Some(source) = source {
        return run_add(&source, &path);
    }
    if !path.exists() {
        eprintln!(
            "configuration file not found: {}\n\nExample content:\n\n\
             [GitHub]\nuser = jane.doe@example.com\nsecret = JBSWY3DPEHPK3PXP\n\n\
             [AWS production]\nissuer = Amazon Web Services\nuser = jane\nsecret = ...\n\
             ; optional: digits (default 6), period (default 30),\n\
             ; algorithm (SHA1 | SHA256 | SHA512)\ndigits = 6\nperiod = 30\nalgorithm = SHA1\n\n\
             Or: totp --add <QR code image | 'otpauth://...'>",
            path.display()
        );
        return ExitCode::FAILURE;
    }

    let entries = match config::load(&path) {
        Ok(e) => e,
        Err(err) => {
            eprintln!("error reading the configuration: {err}");
            return ExitCode::FAILURE;
        }
    };
    let warning = config::permission_warning(&path);

    if once || !io::stdout().is_terminal() {
        if let Some(w) = &warning {
            eprintln!("{w}");
        }
        print_once(&entries);
        return ExitCode::SUCCESS;
    }

    let mut app = App { entries, selected: 0, status: None, warning, clipboard: None };
    match run(&mut app) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("terminal error: {err}");
            ExitCode::FAILURE
        }
    }
}
