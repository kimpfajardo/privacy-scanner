"""Terminal-safe image placement and neon instruments for Privacy Scanner."""
import base64
import math
import os
import secrets
from dataclasses import dataclass
from functools import lru_cache
from io import BytesIO

from PIL import Image, ImageDraw, ImageFilter, ImageFont
from rich.live import Live
from rich.segment import ControlType, Segment

ICE, PINK, PEACH, RIM = "#36efff", "#ff51c8", "#ffad63", "#9674e6"
NEON = (ICE, "#54d5ff", "#75b5ff", "#9995ff", "#bc7aff", "#df62f2", PINK, "#ff659f", "#ff857e", PEACH)
BEAM = ("#593e99", RIM, "#c168fa", PINK, "#ff778d", PEACH, "#ffe18b")
VOID = "#0c091e"
WAKE_OPACITY = .52


def protocol(console):
    """Avoid capability queries on stdin, where the menu is already reading keys."""
    env = os.environ
    term = env.get("TERM", "")
    if (not console.is_interactive or not console.is_terminal or not console.file.isatty()
            or not console.color_system or console.no_color
            or term.startswith(("screen", "tmux", "dumb"))
            or any(env.get(k) for k in ("TMUX", "STY", "SSH_CONNECTION", "SSH_TTY", "NO_COLOR", "RADAR_TEXT"))):
        return None
    if term == "xterm-kitty" and env.get("KITTY_WINDOW_ID"):
        return "kitty"
    app = env.get("TERM_PROGRAM")
    if app == "WarpTerminal" or (app == "iTerm.app" and env.get("ITERM_SESSION_ID")):
        return "iterm"
    return None


@dataclass
class Inline:
    width: int
    height: int
    command: str

    def __rich_console__(self, console, options):
        # Paint from the last cell so Rich's padding never erases the image.
        yield Segment((" " * self.width + "\n") * (self.height - 1) + " " * self.width)
        up = self.height - 1
        move = f"\033[{up}A" if up else ""
        yield Segment(f"\0337{move}\033[{self.width}D{self.command}\0338",
                      control=((ControlType.CURSOR_UP, up), (ControlType.CURSOR_BACKWARD, self.width)))
        yield Segment.line()


def _png(image: Image.Image) -> str:
    data = BytesIO()
    image.save(data, format="PNG", compress_level=4)
    return base64.b64encode(data.getvalue()).decode("ascii")


class Display(Live):
    """Each transient screen owns at most one graphic, replaced in place."""

    def __init__(self, console, screen=False):
        super().__init__(console=console, auto_refresh=False, transient=True, screen=screen, redirect_stdout=False)
        self.protocol = protocol(console)
        self.image_id = secrets.randbelow(2**32 - 1) + 1
        self._delete = f"\033_Ga=d,d=I,i={self.image_id},q=2\033\\"
        self.pending = self.visible = False
        self._layout = None
        self._rows = []

    def picture(self, image: Image.Image, width: int, height: int) -> Inline:
        return self.place_png(_png(image), width, height)

    def place_png(self, payload: str, width: int, height: int) -> Inline:
        if self.protocol == "kitty":
            prefix = f"a=T,f=100,i={self.image_id},q=2,C=1,c={width},r={height},"
            commands = []
            for start in range(0, len(payload), 4096):
                more = int(start + 4096 < len(payload))
                commands.append(f"\033_G{prefix}m={more};{payload[start:start + 4096]}\033\\")
                prefix = ""
            command = "".join(commands)
            self.pending = True
        elif self.protocol == "iterm":
            # Warp stacks images at the same position. Overwrite the top-left cell, then step back.
            replace = " \033[1D" if os.environ.get("TERM_PROGRAM") == "WarpTerminal" else ""
            command = f"{replace}\033]1337;File=inline=1;width={width};height={height};preserveAspectRatio=0:{payload}\a"
        else:
            raise ValueError("Inline graphics unavailable")
        return Inline(width, height, command)

    def clear_picture(self):
        if self.visible:
            self.console.file.write(self._delete)
            self.console.file.flush()
            self.visible = False

    def show(self, frame):
        if self.console.is_alt_screen:
            self._paint(frame)
        else:
            if not self.pending:
                self.clear_picture()
            self.update(frame, refresh=True)
        self.visible, self.pending = self.pending, False

    def _paint(self, frame):
        options = self.console.options
        width, height = options.size
        rows = self.console.render_lines(frame, options)[:height]
        rows.extend([[Segment(" " * width)]] * (height - len(rows)))

        # A moved or resized picture needs its old footprint repainted, including blank cells.
        picture = None
        if self.protocol:
            picture = next(((y, Segment.get_line_length(row[:i]), part.control)
                            for y, row in enumerate(rows) for i, part in enumerate(row) if part.control), None)
            self.pending = self.protocol == "kitty" and picture is not None
        layout = (options.size, picture)
        updates = []
        for y, row in enumerate(rows):
            start = tail = 0
            if layout == self._layout:
                old = self._rows[y]
                if old == row:
                    continue
                # Skip shared padding over the graphic. A moving sweep normally changes one control segment.
                limit = min(len(old), len(row))
                while start < limit and old[start] == row[start]:
                    start += 1
                while tail < limit - start and old[-1 - tail] == row[-1 - tail]:
                    tail += 1
            updates.append((Segment.get_line_length(row[:start]), y, row[start:len(row) - tail]))

        if updates:
            first, last = updates[0][2], updates[-1][2]
            if self.visible and not self.pending:
                first.insert(0, Segment(self._delete))
            if self.protocol:
                # Synchronized output keeps the old frame visible while a large PNG crosses the PTY.
                first.insert(0, Segment("\033[?2026h"))
                last.append(Segment("\033[?2026l"))
            with self.console:
                for x, y, parts in updates:
                    self.console.update_screen_lines([parts], x=x, y=y)
        self._layout, self._rows = layout, rows

    def stop(self):
        try:
            super().stop()
        finally:
            self.clear_picture()
            self._layout, self._rows = None, []


@lru_cache(maxsize=4)
def _dial(size):
    center = size // 2
    image = Image.new("RGB", (size, size), VOID)
    draw = ImageDraw.Draw(image)
    for i in range(120):
        a = i * math.tau / 120
        outer = center - 3
        inner = outer - (size // 55 if i % 5 == 0 else size // 125)
        draw.line([(center + r * math.cos(a), center + r * math.sin(a)) for r in (inner, outer)],
                  RIM if i % 5 == 0 else "#483464", width=2)
    for fraction, color in ((.3, PEACH), (.6, PINK), (.9, RIM)):
        r = int(fraction * center)
        draw.ellipse((center - r, center - r, center + r, center + r), outline=color, width=max(2, size // 300))
    glow = image.filter(ImageFilter.GaussianBlur(size / 90))
    return Image.blend(image, glow, .34)


@lru_cache(maxsize=2)
def _gradient(colors, width):
    gradient = Image.new("RGB", (len(colors), 1))
    gradient.putdata([tuple(bytes.fromhex(c[1:])) for c in colors])
    return gradient.resize((width, 1))


def _draw_radar(rows, beam, trail, points):
    size = min(960, rows * 32)
    c = size // 2
    image = _dial(size).copy()
    draw = ImageDraw.Draw(image)
    # Project a continuous sunset gradient across the wake without a per-pixel Python loop.
    edge = None
    gradient = _gradient((VOID, *BEAM), 128)
    for i in range(129):
        a = beam - trail * (1 - i / 128)
        tip = (c + (c - 7) * math.cos(a), c + (c - 7) * math.sin(a))
        if edge:
            draw.polygon([(c, c), edge, tip], gradient.getpixel((i - 1, 0)))
        edge = tip
    image = Image.blend(_dial(size), image, WAKE_OPACITY)
    draw = ImageDraw.Draw(image)
    draw.line([(c, c), tip], "#ffedbe", max(2, size // 180))
    r = max(12, size // 37)
    font = ImageFont.load_default(size=int(1.45 * r))
    if rows >= 17:
        for radius, text in ((.45, "near"), (.75, "far")):
            draw.text((c, c + c * radius), text, fill="#c3acff", font=font, anchor="mm", stroke_width=2, stroke_fill=VOID)
    for distance, angle, symbol, color, lit in points:
        x = c + round(distance * c * math.cos(angle))
        y = c + round(distance * c * math.sin(angle))
        if symbol == "•":
            d = r // 3
            draw.ellipse((x - d, y - d, x + d, y + d), color)
            continue
        draw.ellipse((x - r, y - r, x + r, y + r), color if lit else VOID, color, max(2, r // 6))
        ink = VOID if lit else color
        if symbol == "⌂":
            d = int(.58 * r)
            draw.polygon([(x - d, y), (x, y - d), (x + d, y)], ink)
            draw.rectangle((x - .7*d, y, x + .7*d, y + .9*d), ink)
            draw.rectangle((x - .2*d, y + .4*d, x + .2*d, y + d), color if lit else VOID)
        else:
            draw.text((x, y), symbol, font=font, anchor="mm", fill=ink, stroke_width=1)
    star = []
    for i in range(10):
        a, d = i * math.pi / 5, r if i % 2 == 0 else r * .46
        star.append((c + math.sin(a) * d, c - math.cos(a) * d))
    draw.polygon(star, ICE, outline=VOID)
    return image


@lru_cache(maxsize=1)
def _radar_palette(trail):
    # Sample both marker colors once so the stationary dial never changes color as the beam moves.
    markers = [(.5, math.pi, "1", ICE, True), (.5, math.pi / 2, "⌂", PEACH, True)]
    sample = _draw_radar(17, 0, trail, markers)
    palette = sample.quantize(192, method=Image.Quantize.FASTOCTREE)
    # Reserve the remaining 64 colors for the gradient to avoid banding.
    ramp = Image.blend(Image.new("RGB", (64, 1), VOID), _gradient((VOID, *BEAM), 64), WAKE_OPACITY)
    palette.putpalette(bytes(palette.getpalette()[:192 * 3]) + ramp.tobytes())
    return palette


def radar_image(rows, beam, trail, points):
    image = _draw_radar(rows, beam, trail, points)
    return image.quantize(palette=_radar_palette(trail), dither=Image.Dither.NONE)


@lru_cache(maxsize=1)
def masthead() -> str:
    """Striped sunset and the wordmark in a 64 × 5 cell slot."""
    image = Image.new("RGB", (1280, 200), VOID)
    sun = Image.new("RGB", (180, 180), VOID)
    draw = ImageDraw.Draw(sun)
    for i, color in enumerate(reversed(BEAM)):
        draw.rectangle((0, 26*i, 180, 26*i+21), color)
    disk = Image.new("L", sun.size)
    ImageDraw.Draw(disk).ellipse((0, 0, 179, 179), 255)
    image.paste(sun, (14, 10), disk)
    font: ImageFont.FreeTypeFont | ImageFont.ImageFont
    try:
        font = ImageFont.truetype("/System/Library/Fonts/Supplemental/Arial Black.ttf", 94)
    except OSError:
        font = ImageFont.load_default(size=94)
    mask = Image.new("L", image.size)
    ImageDraw.Draw(mask).text((744, 97), "PRIVACY SCANNER", font=font, anchor="mm", fill=255)
    gradient = _gradient(NEON, 1040).resize((1040, 200))
    image.paste(gradient, (220, 0), mask.crop((220, 0, 1260, 200)))
    return _png(Image.blend(image, image.filter(ImageFilter.GaussianBlur(11)), .22))


@lru_cache(maxsize=1)
def meter_png(width, fraction):
    w, h = width * 16, 96
    image = Image.new("RGB", (w, h), VOID)
    draw = ImageDraw.Draw(image)
    for x in range(8, w-7, 12):
        k = x / w
        half = 4 + int(k * 32)
        color = NEON[int(k * len(NEON))] if k <= fraction else "#41345f"
        draw.rounded_rectangle((x-3, h//2-half, x+3, h//2+half), radius=3, fill=color)
    image = Image.blend(image, image.filter(ImageFilter.GaussianBlur(6)), .32)
    x = round(6 + fraction * (w-12))
    ImageDraw.Draw(image).rounded_rectangle((x-3, 5, x+3, h-6), radius=3, fill="#fff2cf")
    return _png(image)
