"""The 'Network Diagram' sheet: one picture per account and region, rendered in pure Python (no Pillow)."""
from __future__ import annotations

from .rasterdiagram import canvas_size, to_png

SHEET = "Network Diagram"
NOTE = ("Route tables decide public / private: a subnet is Public when its default route goes to an internet gateway. "
        "Solid lines are attachments, dashed lines are VPN and VPC peering. The full layout is also in the HTML report "
        "and the .drawio file (opens in draw.io / diagrams.net).")
ROW_PX = 20            # default row height, 15 pt


def png_image(data: bytes, width: int, height: int):
    """An openpyxl picture built from PNG bytes. openpyxl's own Image needs Pillow just to read the size and format;
    here both are given, and `_data()` (what the writer stores in xl/media/imageN.png) returns the bytes as they are.
    The writer only touches `.path`, `._data()`, `.anchor`, `.width` and `.height` (writer/excel.py,
    drawing/spreadsheet_drawing.py), so a subclass that skips Image.__init__ is enough."""
    from openpyxl.drawing.image import Image

    class _PngImage(Image):
        def __init__(self):                    # not Image.__init__: it opens the data with Pillow
            self.ref = None
            self.format = "png"
            self.width, self.height = width, height

        def _data(self):
            return data

    return _PngImage()


def write_network_sheet(ws, res, diagrams: list, account_name: str, Font, notes: list | None = None) -> None:
    from openpyxl.worksheet.properties import PageSetupProperties
    from .netdiagram import clean
    from .xlsxutil import banner
    banner(ws, res)
    ws.append((f"{account_name.strip()} - {SHEET}" if account_name.strip() else SHEET,))
    ws.cell(row=ws.max_row, column=1).font = Font(bold=True, size=14)
    ws.append((NOTE,))
    ws.cell(row=ws.max_row, column=1).font = Font(italic=True, color="666666")
    row, widest = ws.max_row + 2, 0
    for d in diagrams:
        ws.cell(row=row, column=1, value=clean(f"{d.account} {d.region}")).font = Font(bold=True, size=12)
        w, h = canvas_size(d, res.marking)
        # sharp when zoomed: drawn at 2x, shown at its logical size
        ws.add_image(png_image(to_png(d, 2, res.marking, notes), w, h), f"A{row + 1}")
        row += 2 + -(-h // ROW_PX)
        widest = max(widest, w)
    # touch the last row and column so the printed area (and the nav bar's width) covers the pictures
    ws.cell(row=row, column=max(1, -(-widest // 64)))
    ws.page_setup.orientation = "landscape"
    ws.sheet_properties.pageSetUpPr = PageSetupProperties(fitToPage=True)
    ws.page_setup.fitToHeight = 0
