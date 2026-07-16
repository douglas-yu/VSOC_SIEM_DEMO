from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QColor,
    QFont,
    QFontDatabase,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QPolygonF,
)
from PySide6.QtWidgets import QApplication, QSplashScreen


def build_app_icon() -> QIcon:
    icon = QIcon()
    for size in (32, 64, 128, 256):
        icon.addPixmap(_build_icon_pixmap(size))
    return icon


def build_splash_screen() -> QSplashScreen:
    splash = QSplashScreen(build_splash_pixmap())
    splash.setWindowFlag(Qt.WindowStaysOnTopHint, True)
    splash.showMessage(
        "Initializing demo fleet, rules, and incident correlation...",
        Qt.AlignBottom | Qt.AlignLeft,
        QColor("#e2e8f0"),
    )
    return splash


def build_splash_pixmap(width: int = 1120, height: int = 640) -> QPixmap:
    pixmap = QPixmap(width, height)
    pixmap.fill(Qt.transparent)

    painter = QPainter(pixmap)
    try:
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setRenderHint(QPainter.TextAntialiasing)

        background = QLinearGradient(0, 0, width, height)
        background.setColorAt(0.0, QColor("#020617"))
        background.setColorAt(0.45, QColor("#0f172a"))
        background.setColorAt(1.0, QColor("#0b2239"))
        painter.fillRect(pixmap.rect(), background)

        _draw_grid(painter, width, height)
        _draw_signal_arcs(painter, width, height)

        card_rect = QRectF(70, 92, width - 140, height - 184)
        painter.setPen(QPen(QColor("#38bdf8"), 2))
        painter.setBrush(QColor(12, 26, 44, 228))
        painter.drawRoundedRect(card_rect, 28, 28)

        painter.drawPixmap(110, 145, _build_icon_pixmap(180))

        title_font = _preferred_font(26, 700)
        subtitle_font = _preferred_font(13, 500)
        small_font = _preferred_font(11, 500)
        pill_font = _preferred_font(11, 700)

        painter.setPen(QColor("#f8fafc"))
        painter.setFont(title_font)
        painter.drawText(QRectF(330, 145, 650, 80), Qt.AlignLeft | Qt.AlignVCenter, "Vehicle Cyber Security Incident Event Management System")

        painter.setPen(QColor("#94a3b8"))
        painter.setFont(subtitle_font)
        painter.drawText(
            QRectF(330, 225, 620, 70),
            Qt.TextWordWrap,
            "VSOC demo and training console for fleet alert triage, rule engineering, vehicle telemetry review, and correlation-driven incident analysis.",
        )

        _draw_pill(painter, QRectF(330, 315, 126, 34), "ALERTS", pill_font, QColor("#7c2d12"), QColor("#fdba74"))
        _draw_pill(painter, QRectF(470, 315, 152, 34), "INCIDENTS", pill_font, QColor("#1d4ed8"), QColor("#93c5fd"))
        _draw_pill(painter, QRectF(636, 315, 112, 34), "RULES", pill_font, QColor("#14532d"), QColor("#86efac"))

        painter.setPen(QColor("#cbd5e1"))
        painter.setFont(small_font)
        left_x = 330
        top_y = 390
        line_gap = 36
        bullets = [
            "Embedded demo fleets with OTA, CAN, diagnostics, ADAS, V2X, charging, wireless, and backend abuse scenarios.",
            "Rule library with editable detection logic, severity tuning, and mapped demo alerts.",
            "Correlation workflow that groups alerts into higher-level attack storylines for VSOC training.",
        ]
        for index, text in enumerate(bullets):
            y = top_y + index * line_gap
            painter.setBrush(QColor("#38bdf8"))
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(QPointF(left_x + 7, y + 7), 4, 4)
            painter.setPen(QColor("#cbd5e1"))
            painter.drawText(QRectF(left_x + 24, y - 6, 650, 24), Qt.AlignLeft | Qt.AlignVCenter, text)

        painter.setPen(QColor("#38bdf8"))
        painter.setFont(_preferred_font(12, 700))
        painter.drawText(QRectF(110, height - 92, width - 220, 24), Qt.AlignLeft | Qt.AlignVCenter, "Vehicle SIEMS Demo")
        painter.setPen(QColor("#64748b"))
        painter.setFont(small_font)
        painter.drawText(
            QRectF(110, height - 62, width - 220, 24),
            Qt.AlignLeft | Qt.AlignVCenter,
            "Preparing embedded assets, fleet telemetry context, and analyst training views.",
        )
    finally:
        painter.end()
    return pixmap


def _build_icon_pixmap(size: int) -> QPixmap:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)

    painter = QPainter(pixmap)
    try:
        painter.setRenderHint(QPainter.Antialiasing)

        background = QLinearGradient(0, 0, size, size)
        background.setColorAt(0.0, QColor("#0ea5e9"))
        background.setColorAt(0.55, QColor("#1d4ed8"))
        background.setColorAt(1.0, QColor("#1e293b"))
        painter.setPen(Qt.NoPen)
        painter.setBrush(background)
        painter.drawRoundedRect(QRectF(0, 0, size, size), size * 0.18, size * 0.18)

        painter.setPen(QPen(QColor("#e0f2fe"), max(2, size // 28)))
        shield = QPainterPath()
        shield.moveTo(size * 0.50, size * 0.15)
        shield.lineTo(size * 0.77, size * 0.26)
        shield.lineTo(size * 0.72, size * 0.62)
        shield.quadTo(size * 0.69, size * 0.83, size * 0.50, size * 0.91)
        shield.quadTo(size * 0.31, size * 0.83, size * 0.28, size * 0.62)
        shield.lineTo(size * 0.23, size * 0.26)
        shield.closeSubpath()
        painter.setBrush(QColor(10, 20, 34, 170))
        painter.drawPath(shield)

        painter.setPen(QPen(QColor("#bae6fd"), max(2, size // 32)))
        painter.setBrush(Qt.NoBrush)
        painter.drawArc(QRectF(size * 0.24, size * 0.42, size * 0.52, size * 0.24), 0, 180 * 16)
        painter.drawArc(QRectF(size * 0.31, size * 0.34, size * 0.38, size * 0.24), 0, 180 * 16)

        painter.setBrush(QColor("#f8fafc"))
        painter.setPen(Qt.NoPen)
        body = QPainterPath()
        body.moveTo(size * 0.32, size * 0.58)
        body.lineTo(size * 0.40, size * 0.48)
        body.lineTo(size * 0.60, size * 0.48)
        body.lineTo(size * 0.68, size * 0.58)
        body.lineTo(size * 0.66, size * 0.69)
        body.lineTo(size * 0.58, size * 0.69)
        body.lineTo(size * 0.54, size * 0.61)
        body.lineTo(size * 0.46, size * 0.61)
        body.lineTo(size * 0.42, size * 0.69)
        body.lineTo(size * 0.34, size * 0.69)
        body.closeSubpath()
        painter.drawPath(body)
        painter.drawEllipse(QPointF(size * 0.41, size * 0.72), size * 0.05, size * 0.05)
        painter.drawEllipse(QPointF(size * 0.59, size * 0.72), size * 0.05, size * 0.05)
    finally:
        painter.end()
    return pixmap


def _draw_grid(painter: QPainter, width: int, height: int) -> None:
    painter.setPen(QPen(QColor(56, 189, 248, 28), 1))
    step = 48
    for x in range(0, width, step):
        painter.drawLine(x, 0, x, height)
    for y in range(0, height, step):
        painter.drawLine(0, y, width, y)


def _draw_signal_arcs(painter: QPainter, width: int, height: int) -> None:
    painter.setPen(QPen(QColor(14, 165, 233, 80), 3))
    painter.setBrush(Qt.NoBrush)
    painter.drawArc(QRectF(width - 360, -120, 420, 420), 210 * 16, 90 * 16)
    painter.drawArc(QRectF(width - 420, -180, 560, 560), 210 * 16, 90 * 16)

    painter.setPen(QPen(QColor(56, 189, 248, 110), 2))
    polygon = QPolygonF(
        [
            QPointF(70, height - 140),
            QPointF(160, height - 190),
            QPointF(230, height - 145),
            QPointF(330, height - 215),
            QPointF(430, height - 168),
            QPointF(520, height - 244),
        ]
    )
    painter.drawPolyline(polygon)


def _draw_pill(painter: QPainter, rect: QRectF, text: str, font: QFont, fill: QColor, text_color: QColor) -> None:
    painter.setPen(Qt.NoPen)
    painter.setBrush(fill)
    painter.drawRoundedRect(rect, 17, 17)
    painter.setPen(text_color)
    painter.setFont(font)
    painter.drawText(rect, Qt.AlignCenter, text)


def _preferred_font(size: int, weight: int) -> QFont:
    families = QFontDatabase.families()
    qt_weight = _qt_font_weight(weight)
    for family in ("Segoe UI", "Bahnschrift", "Arial"):
        if family in families:
            font = QFont(family, size)
            font.setWeight(qt_weight)
            return font
    font = QFont()
    font.setPointSize(size)
    font.setWeight(qt_weight)
    return font


def _qt_font_weight(weight: int) -> QFont.Weight:
    if weight >= 700:
        return QFont.Weight.Bold
    if weight >= 600:
        return QFont.Weight.DemiBold
    return QFont.Weight.Medium