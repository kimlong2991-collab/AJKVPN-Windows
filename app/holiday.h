// Living scenes of the Day and Night themes and the holiday themes (Christmas, New Year, Chinese New Year, Khmer New Year, Water Festival) and the stars of the AnajakVPN theme, drawn in code like the phone
// app's HolidayArt.kt: a still background (sky, scene on the ground line, garland) in one pixmap, and small things moving over it.
#pragma once
#include <QElapsedTimer>
#include <QPainter>
#include <QPixmap>
#include <QRegion>
#include <QString>
#include <QTimer>
#include <QWidget>
#include <algorithm>
#include <functional>
#include <vector>

class HolidayArt {
public:
    enum Kind { None, Christmas, NewYear, Chinese, Khmer, Water, Day, Moon, Night };     // Moon = the Night theme, Night = AnajakVPN
    static Kind kindOf(const QString& themeId);
    explicit HolidayArt(Kind k) : kind_(k) {}
    Kind kind() const { return kind_; }

    // Draws the still picture for an area of w x h (its ground line at `ground`), everything enlarged by `scale`.
    void prepare(int w, int h, int ground, double scale, double dpr);
    const QPixmap& still() const { return still_; }
    // The moving things at time t (seconds): painted with g, and / or their areas added to `area`.
    void moving(QPainter* g, QRegion* area, double t) const;
    // AnajakVPN theme: the stars drift up, faster while connecting. mood: 0 = off, 1 = connecting, 2 = on.
    void advance(double t, int mood);
    // Its picture for the theme picker: stars, glass cards, the bottom bar with the red button (w x h pixels).
    static void nightPreview(QPainter& g, double w, double h);

private:
    Kind kind_;
    double w_ = 0, h_ = 0, ground_ = 0, scale_ = 1, dpr_ = 1;      // w_, h_, ground_ in scene units (pixels / scale)
    QPixmap still_, front_;                                         // front_: Day / Night, the land once more: clouds and balloons go behind it
    std::vector<QPixmap> sprites_, boats_, clouds_;                 // clouds_: the cloud, then two hot-air balloons
    double travel_ = 0, last_ = 0;

    QPixmap canvas(double w, double h, const std::function<void(QPainter&)>& paint) const;
    void sky(QPainter& g) const;
    void christmas(QPainter& g) const;
    void city(QPainter& g) const;
    void pagodas(QPainter& g) const;
    void angkor(QPainter& g) const;
    void palace(QPainter& g) const;
    void field(QPainter& g) const;
    void lake(QPainter& g) const;
    double lightY() const { return std::max(58.0, ground_ - 268); }       // where the sun and the moon stand
    void picture(QPainter* g, QRegion* area, const QPixmap& pm, double x, double y, double w, double h, double alpha) const;
    void daySky(QPainter* g, QRegion* area, double t) const;
    void dayAir(QPainter* g, QRegion* area, double t) const;
    void nightSky(QPainter* g, QRegion* area, double t) const;
    void nightAir(QPainter* g, QRegion* area, double t) const;
    void drift(QPainter* g, QRegion* area, double t, double alpha) const;
    void stars(QPainter* g, QRegion* area, double t) const;
    void river(QPainter* g, QRegion* area, double t) const;
    void garland(QPainter& g) const;
    void makeSprites();
    void land(QPainter& g, const QColor& c, double y, double amp, double shift) const;
    void mark(QRegion* area, double x, double y, double r) const;
    void sprite(QPainter* g, QRegion* area, int n, double x, double y, double size, double deg, double alpha) const;
    void snow(QPainter* g, QRegion* area, double t) const;
    void fall(QPainter* g, QRegion* area, double t, int n) const;
    void lanterns(QPainter* g, QRegion* area, double t) const;
    void fireworks(QPainter* g, QRegion* area, double t) const;
    void confetti(QPainter* g, QRegion* area, double t) const;
    void twinkle(QPainter* g, QRegion* area, double t) const;
    int swags() const;
};

// Right side of the main window: the theme's background colour, or the holiday scene behind the cards. Only the small areas
// where something moved are repainted (never those under a card), 30 times a second while the window is in front.
class HolidayPane : public QWidget {
public:
    explicit HolidayPane(int footerHeight, QWidget* parent = nullptr);
    std::function<QRegion()> covered;                   // areas hidden by cards, in this widget's coordinates
    void setMood(int m) { mood_ = m; }                  // 0 = off, 1 = connecting, 2 = connected (AnajakVPN theme)
protected:
    void paintEvent(QPaintEvent*) override;
    void resizeEvent(QResizeEvent*) override;
    void showEvent(QShowEvent*) override;
    void hideEvent(QHideEvent*) override;
private:
    HolidayArt art_{HolidayArt::None};
    int footer_, mood_ = 0;
    bool stale_ = true, moving_ = false;
    QTimer timer_;
    QElapsedTimer clock_;
    double t_ = 0;
    QRegion last_;
    void sync();
    void tick();
};
