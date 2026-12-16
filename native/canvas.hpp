#pragma once
#include "core.hpp"
class Canvas : public QWidget {
  public:
    QPixmap image, rendered;
    quint64 requestId = 0;
    void loadBackground(S path) {
        const auto version = ++requestId;
        image = rendered = QPixmap();
        update();
        if (path.isEmpty() || mode == "off")
            return;
        auto watcher = new QFutureWatcher<QImage>(this);
        connect(watcher, &QFutureWatcher<QImage>::finished, this, [this, version, watcher] {
            watcher->deleteLater();
            if (requestId == version) {
                image = QPixmap::fromImage(watcher->result());
                update();
            }
        });
        watcher->setFuture(QtConcurrent::run([path] { return QImage(path); }));
    }
    S mode;
    int dim = 0, blend = 0;
    QColor color;
    void paintEvent(QPaintEvent *) override {
        QPainter p(this);
        p.fillRect(rect(), color);
        if (image.isNull() || mode == "off")
            return;
        QRect zone = rect();
        if (mode == "banner")
            zone.setHeight(qMin(height(), 220));
        p.setClipRect(zone);
        if (mode == "tile")
            p.drawTiledPixmap(zone, image);
        else {
            // Cache only visible pixels, even for very wide or tall source images.
            const auto dpi = devicePixelRatioF();
            const auto px = zone.size() * dpi;
            if (rendered.size() != px || rendered.devicePixelRatio() != dpi) {
                rendered = QPixmap(px);
                rendered.setDevicePixelRatio(dpi);
                rendered.fill(Qt::transparent);
                QPainter layer(&rendered);
                layer.setRenderHint(QPainter::SmoothPixmapTransform);
                auto size = image.size().scaled(zone.size(), mode == "contain" ? Qt::KeepAspectRatio
                                                                                : Qt::KeepAspectRatioByExpanding);
                QRect r(QPoint(), size);
                r.moveCenter(zone.center());
                layer.drawPixmap(r, image);
            }
            p.drawPixmap(zone.topLeft(), rendered);
        }
        p.fillRect(zone, QColor(0, 0, 0, qBound(0, dim * 255 / 100, 255)));
        auto tint = color;
        tint.setAlpha(qBound(0, blend * 255 / 100, 255));
        p.fillRect(zone, tint);
    }
};
class DropIcon : public QWidget {
  public:
    QColor accent;
    explicit DropIcon() { setFixedSize(74, 76); }
    void paintEvent(QPaintEvent *) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        QColor soft = accent;
        soft.setAlpha(22);
        p.setPen(Qt::NoPen);
        p.setBrush(soft);
        p.drawRoundedRect(0, 3, 70, 70, 19, 19);
        p.setBrush(accent);
        p.drawRoundedRect(13, 29, 44, 25, 5, 5);
        p.drawRoundedRect(13, 23, 22, 17, 4, 4);
        p.setBrush(QColor("#feaa4c"));
        p.drawRoundedRect(30, 18, 21, 12, 3, 3);
        p.setBrush(accent);
        p.drawRoundedRect(13, 29, 44, 25, 5, 5);
        p.setPen(QPen(Qt::white, 2.4, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        p.drawLine(35, 33, 35, 47);
        p.drawLine(29, 41, 35, 47);
        p.drawLine(41, 41, 35, 47);
    }
};
