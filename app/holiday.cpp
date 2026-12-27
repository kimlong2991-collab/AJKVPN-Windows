#include "holiday.h"
#include "theme.h"
#include <QDate>
#include <QFont>
#include <QFontMetricsF>
#include <QLinearGradient>
#include <QPaintEvent>
#include <QPainterPath>
#include <QRadialGradient>
#include <algorithm>
#include <cmath>

namespace {
constexpr double kPi = 3.14159265358979323846, kTau = 2 * kPi;
constexpr double kSceneH = 210;                         // height of the scene above the ground line, scene units

// The same "random" number 0..1 for the same input.
double rnd(int i, int k) { const double v = std::sin(i * 127.1 + k * 311.7) * 43758.5453; return v - std::floor(v); }
double wrap(double v, double m) { return v - std::floor(v / m) * m; }
QColor c(unsigned rgb, double a = 1) { QColor q(int(rgb >> 16 & 255), int(rgb >> 8 & 255), int(rgb & 255)); q.setAlphaF(std::min(1.0, std::max(0.0, a))); return q; }

const unsigned kLights[] = {0xFF5A6E, 0xFFD36B, 0x58C79A, 0x7CC8F2};
const unsigned kFlags[] = {0x1F4FA8, 0xD8323C, 0xF3A81C, 0x2E9A6B};
const unsigned kBurst[] = {0xFFD36B, 0xFF7AB8, 0x7CC8F2, 0x9BE07A, 0xFF9A5A, 0xB79CFF};
const unsigned kPaper[] = {0xFF8A5C, 0x4FD2E8, 0xFFC857, 0xF07CB0};
const unsigned kGold = 0xF3BE55, kSnow = 0xDCEBF0;

void fill(QPainter& g, const QColor& q) { g.setPen(Qt::NoPen); g.setBrush(q); }
void dot(QPainter& g, double x, double y, double r) { g.drawEllipse(QPointF(x, y), r, r); }
void oval(QPainter& g, double x, double y, double rx, double ry) { g.drawEllipse(QPointF(x, y), rx, ry); }
void box(QPainter& g, double x, double y, double x2, double y2, double r = 0) {
    const QRectF q(x, y, x2 - x, y2 - y);
    if (r > 0) g.drawRoundedRect(q, r, r); else g.drawRect(q);
}
void pen(QPainter& g, const QColor& q, double w) { g.setBrush(Qt::NoBrush); g.setPen(QPen(q, w, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); }
void line(QPainter& g, double x, double y, double x2, double y2) { g.drawLine(QPointF(x, y), QPointF(x2, y2)); }
void shape(QPainter& g, const QColor& q, QPainterPath p) { p.closeSubpath(); fill(g, q); g.drawPath(p); }
void disc(QPainter& g, double x, double y, double r, std::initializer_list<std::pair<double, QColor>> stops) {
    QRadialGradient gr(QPointF(x, y), r);
    for (const auto& s : stops) gr.setColorAt(s.first, s.second);
    g.setPen(Qt::NoPen); g.setBrush(gr); dot(g, x, y, r);
}

void star(QPainter& g, double x, double y, double r, const QColor& q) {
    QPainterPath p;
    for (int i = 0; i < 10; i++) {
        const double a = -kPi / 2 + i * kTau / 10, k = i % 2 == 0 ? r : r * .45;
        const QPointF pt(x + std::cos(a) * k, y + std::sin(a) * k);
        if (i == 0) p.moveTo(pt); else p.lineTo(pt);
    }
    shape(g, q, p);
}

// ---------------------------------------------------------------- Christmas
void pine(QPainter& g, double x, double y, double ht, const QColor& q, bool snowy) {
    fill(g, c(0x4A2C22)); box(g, x - ht * .035, y - 4, x + ht * .035, y + ht * .07);
    const double ks[] = {1, .74, .48}, tiers[] = {.5, .4, .34};
    for (int i = 0; i < 3; i++) {
        const double b = y - ht * (1 - ks[i]) * .92, ww = ht * .3 * (.45 + .55 * ks[i]), t = ht * tiers[i], tp = b - t;
        QPainterPath p; p.moveTo(x, tp); p.lineTo(x + ww, b); p.quadTo(x, b + ht * .06, x - ww, b); shape(g, q, p);
        if (!snowy) continue;
        QPainterPath s; s.moveTo(x, tp); s.lineTo(x + ww * .42, b - t * .58);
        s.quadTo(x + ww * .1, b - t * .4, x - ww * .05, b - t * .6); s.quadTo(x - ww * .2, b - t * .44, x - ww * .42, b - t * .58);
        shape(g, c(kSnow), s);
    }
}

void cabin(QPainter& g) {
    fill(g, c(0x6D5248)); box(g, 43, -22, 52, 0);
    fill(g, c(kSnow)); box(g, 41, -25, 54, -20, 2);
    disc(g, 32, 30, 46, {{0.0, c(0xFFCF70, .33)}, {1.0, c(0xFFCF70, 0)}});
    fill(g, c(0x6A3728)); box(g, 4, 12, 60, 46);
    pen(g, c(0, .2), 1.4); line(g, 4, 23, 60, 23); line(g, 4, 34, 60, 34);
    QPainterPath r; r.moveTo(-8, 15); r.lineTo(32, -21); r.lineTo(72, 15); r.quadTo(65, 19, 58, 13); r.lineTo(32, -9); r.lineTo(6, 13); r.quadTo(0, 19, -8, 15);
    shape(g, c(kSnow), r);
    fill(g, c(0xFFD978)); box(g, 11, 22, 23, 33, 1); box(g, 41, 22, 53, 33, 1);
    pen(g, c(0x5A2D20), 1.3); line(g, 17, 22, 17, 33); line(g, 11, 27.5, 23, 27.5); line(g, 47, 22, 47, 33); line(g, 41, 27.5, 53, 27.5);
    fill(g, c(0xB51E35)); box(g, 27, 24, 37, 46, 1);
    pen(g, c(0x7FD0A4), 1.6); dot(g, 32, 31, 2.6);
}

// ---------------------------------------------------------------- Chinese New Year
void roof(QPainter& g, double y, double half, double ht) {
    QPainterPath p; p.moveTo(-half - 6, y - 5); p.quadTo(-half * .55, y - 1, -half * .42, y - ht); p.lineTo(half * .42, y - ht);
    p.quadTo(half * .55, y - 1, half + 6, y - 5); p.quadTo(half, y + 2, half - 4, y + 2); p.lineTo(-half + 4, y + 2); p.quadTo(-half, y + 2, -half - 6, y - 5);
    shape(g, c(0x8E1B1F), p);
    QPainterPath e; e.moveTo(-half - 6, y - 5); e.quadTo(-half, y + 2, -half + 4, y + 2); e.lineTo(half - 4, y + 2); e.quadTo(half, y + 2, half + 6, y - 5);
    pen(g, c(kGold), 1.5); g.drawPath(e);
}

void tower(QPainter& g, double x, double k) {
    g.save(); g.translate(x, 184); g.scale(k, k);
    double y = 0;
    for (int i = 0; i < 5; i++) {
        const double half = 31 - i * 4.4, wall = 15 - i * .8;
        fill(g, c(0x5E1015)); box(g, -half * .74, y - wall, half * .74, y + 1);
        fill(g, c(0xFFCB62));
        for (int q = -1; q < 2; q++) box(g, q * half * .44 - 2.6, y - wall + 4, q * half * .44 + 2.6, y - 2, 1.4);
        y -= wall; roof(g, y, half, 9); y -= 8;
    }
    fill(g, c(0x8E1B1F)); box(g, -1.2, y - 15, 1.2, y); dot(g, 0, y - 6, 3); dot(g, 0, y - 15, 1.9);
    g.restore();
}

void plum(QPainter& g, double x, double y, double r) {
    fill(g, c(0xFFB3BE));
    for (int i = 0; i < 5; i++) { const double a = i * kTau / 5 - kPi / 2; dot(g, x + std::cos(a) * r * .62, y + std::sin(a) * r * .62, r * .62); }
    fill(g, c(0xFFD36B)); dot(g, x, y, r * .3);
}

void lantern(QPainter& g, double x, double y, double k) {
    g.save(); g.translate(x, y); g.scale(k, k);
    fill(g, c(0xE2352F)); oval(g, 0, 0, 11, 9);
    pen(g, c(0xFFC95E, .6), 1); oval(g, 0, 0, 6, 9); line(g, 0, -9, 0, 9);
    fill(g, c(kGold)); box(g, -5.5, -11, 5.5, -8, 1); box(g, -5.5, 8, 5.5, 11, 1);
    pen(g, c(kGold), 1.2); for (int q = -1; q < 2; q++) line(g, q * 2.4, 11, q * 2.4, 18);
    g.restore();
}

// ---------------------------------------------------------------- Khmer New Year
// One tower of Angkor Wat: a lotus bud built from ledges.
void prasat(QPainter& g, const QColor& q, double x, double base, double half, double ht) {
    fill(g, q);
    const double step = ht / 9;
    for (int i = 0; i < 9; i++) {
        const double k = i / 9.0, hw = half * (1 - std::pow(k, 2.1)) * (i == 0 ? .92 : 1.0), y = base - ht * k;
        box(g, x - hw, y - step * .62, x + hw, y + .6, 1); box(g, x - hw * .88, y - step - .4, x + hw * .88, y - step * .5);
    }
    QPainterPath p; p.moveTo(x - 3, base - ht); p.quadTo(x, base - ht - 4, x, base - ht - 13); p.quadTo(x, base - ht - 4, x + 3, base - ht);
    shape(g, q, p);
}

void temple(QPainter& g, const QColor& q, const QColor& dark) {
    prasat(g, q, 200, 118, 17, 66); prasat(g, q, 158, 124, 12.5, 47); prasat(g, q, 242, 124, 12.5, 47);
    prasat(g, q, 112, 132, 10.5, 37); prasat(g, q, 288, 132, 10.5, 37);
    fill(g, q); box(g, 176, 114, 224, 134); box(g, 142, 122, 258, 138); box(g, 96, 131, 304, 146); box(g, 60, 139, 340, 150);
    fill(g, dark);                                      // gallery openings and the gate
    for (double x = 68; x < 334; x += 9) if (std::abs(x - 197.5) > 16) box(g, x, 142, x + 4, 150, 1.6);
    for (double x = 104; x < 296; x += 9) if (std::abs(x - 198) > 18) box(g, x, 133.5, x + 3.4, 138.5, 1.4);
    box(g, 194, 130, 206, 150, 5);
}

void palm(QPainter& g, double x, double y, double ht, unsigned trunk = 0x7A4A22, unsigned leaf1 = 0x4C8B3F, unsigned leaf2 = 0x3B7534) {
    QPainterPath t; t.moveTo(x, y); t.quadTo(x + 3, y - ht * .5, x, y - ht);
    pen(g, c(trunk), 3); g.drawPath(t);
    const double leaf = ht * .3;
    for (int i = 0; i < 13; i++) {
        const double a = -kPi * (1.17 - i / 12.0 * 1.34), ca = std::cos(a), sa = std::sin(a), ex = x + ca * leaf, ey = y - ht + sa * leaf;
        QPainterPath p; p.moveTo(x, y - ht); p.lineTo(ex + sa * 4.4, ey - ca * 4.4); p.lineTo(ex + ca * 4, ey + sa * 4); p.lineTo(ex - sa * 4.4, ey + ca * 4.4);
        shape(g, c(i % 2 == 0 ? leaf1 : leaf2), p);
    }
}

void lotus(QPainter& g, double x, double y, double k) {
    g.save(); g.translate(x, y); g.scale(k, k);
    fill(g, c(0x3F8F5A)); oval(g, 0, 5, 19, 4.4);
    const double turns[] = {-62, 62, -34, 34, 0};
    const unsigned cols[] = {0xE9729F, 0xE9729F, 0xF394B7, 0xF394B7, 0xFFBDD3};
    for (int i = 0; i < 5; i++) {
        g.save(); g.translate(0, 4); g.rotate(turns[i]);
        QPainterPath p; p.moveTo(0, 1); p.quadTo(-7.5, -8, 0, -20); p.quadTo(7.5, -8, 0, 1); shape(g, c(cols[i]), p);
        g.restore();
    }
    g.restore();
}

// ---------------------------------------------------------------- Water Festival
// Round paper lantern of the garland.
void paper(QPainter& g, const QColor& q) {
    fill(g, q); oval(g, 0, 6.5, 5, 5.6);
    fill(g, c(0xFFFFFF, .4)); oval(g, -1.4, 5, 1.4, 2.6);
    fill(g, c(0xFFD98A)); box(g, -2.2, .2, 2.2, 1.6, .6); box(g, -2.2, 11.4, 2.2, 12.8, .6);
}

// One roof of the Royal Palace: steep, in layers, with turned-up golden ends.
void gable(QPainter& g, double x, double y, double half, double ht) {
    QPainterPath a; a.moveTo(x - half - 5, y); a.quadTo(x - half * .42, y - ht * .28, x, y - ht); a.quadTo(x + half * .42, y - ht * .28, x + half + 5, y); shape(g, c(0xC9791F), a);
    QPainterPath b; b.moveTo(x - half * .66, y - 1); b.quadTo(x - half * .28, y - ht * .3, x, y - ht * .84); b.quadTo(x + half * .28, y - ht * .3, x + half * .66, y - 1); shape(g, c(0xE9A93A), b);
    QPainterPath d; d.moveTo(x - half * .4, y - 1); d.quadTo(x - half * .16, y - ht * .26, x, y - ht * .6); d.quadTo(x + half * .16, y - ht * .26, x + half * .4, y - 1); shape(g, c(0x1F6B57), d);
    QPainterPath e; e.moveTo(x - half - 8, y - 6); e.quadTo(x - half - 5, y, x - half - 1, y - 1); e.quadTo(x - half * .4, y - ht * .3, x, y - ht);
    e.quadTo(x + half * .4, y - ht * .3, x + half + 1, y - 1); e.quadTo(x + half + 5, y, x + half + 8, y - 6);
    e.moveTo(x, y - ht); e.quadTo(x + 1, y - ht - 4, x - 2, y - ht - 7);
    pen(g, c(0xFFDE8C), 1.2); g.drawPath(e);
}

// Golden spire: rings that get smaller, then a needle.
void spire(QPainter& g, double x, double y, double half, double ht) {
    fill(g, c(0xE9A93A));
    for (int i = 0; i < 5; i++) { const double k = 1 - i * .19; box(g, x - half * k, y - ht * .09 * (i + 1), x + half * k, y - ht * .09 * i, 1); }
    QPainterPath p; p.moveTo(x - half * .24, y - ht * .44); p.quadTo(x - .8, y - ht * .6, x, y - ht); p.quadTo(x + .8, y - ht * .6, x + half * .24, y - ht * .44);
    shape(g, c(0xFFD36B), p);
}

void hall(QPainter& g, double x, double base, double half, double ht, int doors) {
    fill(g, c(0xF7DFA8)); box(g, x - half, base - ht, x + half, base);
    fill(g, c(0xD9A85A)); box(g, x - half - 3, base - 3, x + half + 3, base + 1); box(g, x - half - 2, base - ht, x + half + 2, base - ht + 2);
    const double step = half * 2 / doors;
    for (int i = 0; i < doors; i++) {
        fill(g, c(0xFF9E3D)); box(g, x - half + step * (i + .24), base - ht * .68, x - half + step * (i + .76), base - 3, 2);
        fill(g, c(0xFFE9A8)); box(g, x - half + step * (i + .38), base - ht * .5, x - half + step * (i + .62), base - 3, 1);
    }
}

void sideHall(QPainter& g, double x) { hall(g, x, 142, 36, 17, 6); gable(g, x, 126, 38, 22); gable(g, x, 116, 22, 17); spire(g, x, 101, 4.5, 26); }

void nightPalm(QPainter& g, double x, double y, double ht) {
    QPainterPath t; t.moveTo(x, y); t.quadTo(x + 3, y - ht * .5, x, y - ht);
    pen(g, c(0x0B2A3C), 2.6); g.drawPath(t);
    const double leaf = ht * .34;
    for (int i = 0; i < 11; i++) {
        const double a = -kPi * (1.15 - i / 10.0 * 1.3), ca = std::cos(a), sa = std::sin(a), ex = x + ca * leaf, ey = y - ht + sa * leaf;
        QPainterPath p; p.moveTo(x, y - ht); p.lineTo(ex + sa * 4, ey - ca * 4); p.lineTo(ex + ca * 4, ey + sa * 4); p.lineTo(ex - sa * 4, ey + ca * 4);
        shape(g, c(i % 2 == 0 ? 0x14505A : 0x0F3F4C), p);
    }
}

// A long racing boat with its crew, 170 x 34, heading right; back = the paddles are at the end of the stroke.
void boat(QPainter& g, bool back) {
    const double lean = back ? -1.6 : 3.4;
    for (int i = 0; i < 13; i++) {
        const double x = 24 + i * 9.2;
        pen(g, c(0xE9C07A), 1.3); line(g, x + lean * .6, 15, x + lean * 2 + 1, 29);
        pen(g, c(i % 2 == 0 ? 0xE23B3B : 0xFFFFFF), 4); line(g, x, 21, x + lean, 14);
        fill(g, c(0xB9794A)); dot(g, x + lean * 1.3, 9.6, 2.5);
        fill(g, c(0xFFD36B)); box(g, x + lean * 1.3 - 2.5, 7, x + lean * 1.3 + 2.5, 8.6, .6);
    }
    QPainterPath p; p.moveTo(3, 9); p.quadTo(12, 21, 30, 21); p.lineTo(142, 21); p.quadTo(158, 20, 167, 6); p.quadTo(163, 28, 140, 28.5); p.lineTo(28, 28.5); p.quadTo(8, 27, 3, 9);
    shape(g, c(0x8E1F1F), p);
    QPainterPath e; e.moveTo(5, 13); e.quadTo(14, 23, 30, 23.4); e.lineTo(141, 23.4); e.quadTo(157, 22, 165, 11);
    pen(g, c(0xFFCB62), 1.4); g.drawPath(e);
    fill(g, c(0xFFFFFF)); dot(g, 157, 20, 1.9); fill(g, c(0x1A1A1A)); dot(g, 157.5, 20, 1);      // the eye every boat has
    fill(g, c(0xFFCB62)); for (int i = 0; i < 9; i++) dot(g, 36 + i * 12, 26, .9);
}

// ---------------------------------------------------------------- Day and Night (the "field" and the "lake" of the website)
void flower(QPainter& g, double x, double y, double r, unsigned petal, unsigned heart, double size) {
    fill(g, c(petal));
    for (int i = 0; i < 5; i++) { const double a = i * kTau / 5 - kPi / 2; dot(g, x + std::cos(a) * r * .62, y + std::sin(a) * r * .62, r * size); }
    fill(g, c(heart)); dot(g, x, y, r * .3);
}

// A house on stilts with its stairs.
void house(QPainter& g, double x, double y, double k, unsigned wall, unsigned top, unsigned leg, unsigned window) {
    g.save(); g.translate(x, y); g.scale(k, k);
    pen(g, c(leg), 2.4); for (double q : {-17.0, -6.0, 6.0, 17.0}) line(g, q, 0, q, -16);
    pen(g, c(leg), 1.8); line(g, 22, 0, 15, -16); line(g, 25, -4, 18, -4); line(g, 22.5, -10, 16.5, -10);
    fill(g, c(wall)); box(g, -20, -34, 20, -15);
    QPainterPath r; r.moveTo(-27, -32); r.lineTo(-15, -50); r.lineTo(15, -50); r.lineTo(27, -32); shape(g, c(top), r);
    fill(g, c(window)); box(g, -13, -30, -5, -22, 1); box(g, 5, -30, 13, -22, 1);
    fill(g, c(leg)); box(g, -21, -16.5, 21, -14.5);
    g.restore();
}

// Moon crescent, open to the upper right.
void crescent(QPainter& g, double x, double y, double r, unsigned q) {
    g.save(); g.translate(x, y); g.rotate(-28); g.scale(r, r);
    // outer circle through the two horns, back along a smaller circle (Qt counts angles the other way round than Android)
    QPainterPath p; p.arcMoveTo(QRectF(-1, -1, 2, 2), -50); p.arcTo(QRectF(-1, -1, 2, 2), -50, -260); p.arcTo(QRectF(-.1232, -.766, 1.532, 1.532), -270, 180);
    shape(g, c(q), p);
    g.restore();
}

void cloud(QPainter& g, unsigned a, unsigned b) {
    QLinearGradient gr(QPointF(0, 6), QPointF(0, 58)); gr.setColorAt(0, c(a)); gr.setColorAt(1, c(b));
    g.setPen(Qt::NoPen); g.setBrush(gr);
    dot(g, 38, 40, 18); dot(g, 62, 27, 22); dot(g, 92, 30, 20); dot(g, 114, 42, 15); box(g, 26, 38, 124, 58, 10);
}

void balloon(QPainter& g, unsigned a, unsigned b) {
    pen(g, c(0x8A6A45), 1.2); line(g, 22, 52, 25, 72); line(g, 38, 52, 35, 72);
    fill(g, c(0xA8713A)); box(g, 23, 71, 37, 81, 3);
    QPainterPath p; p.moveTo(30, 3); p.cubicTo(52, 3, 57, 24, 50, 38); p.cubicTo(46, 46, 40, 51, 37, 56); p.lineTo(23, 56); p.cubicTo(20, 51, 14, 46, 10, 38); p.cubicTo(3, 24, 8, 3, 30, 3); shape(g, c(a), p);
    QPainterPath q; q.moveTo(30, 3); q.cubicTo(39, 6, 42, 38, 35, 56); q.lineTo(25, 56); q.cubicTo(18, 38, 21, 6, 30, 3); shape(g, c(b), q);
    QPainterPath s; s.moveTo(13, 14); s.quadTo(9, 24, 14, 34); s.quadTo(12, 22, 17, 12); shape(g, c(0xFFFFFF, .33), s);
}
}  // namespace

// ================================================================== HolidayArt
HolidayArt::Kind HolidayArt::kindOf(const QString& id) {
    if (id == "christmas") return Christmas;
    if (id == "newyear") return NewYear;
    if (id == "chinese") return Chinese;
    if (id == "khmer") return Khmer;
    if (id == "waterfest") return Water;
    if (id == "day") return Day;
    if (id == "night") return Moon;
    if (id == "anajak") return Night;
    return None;
}

QPixmap HolidayArt::canvas(double w, double h, const std::function<void(QPainter&)>& paint) const {
    const double k = scale_ * dpr_;
    QPixmap pm(std::max(1, int(std::ceil(w * k))), std::max(1, int(std::ceil(h * k))));
    pm.fill(Qt::transparent);
    QPainter g(&pm);
    g.setRenderHint(QPainter::Antialiasing); g.setRenderHint(QPainter::SmoothPixmapTransform);
    g.scale(k, k);
    paint(g);
    g.end();
    return pm;
}

void HolidayArt::prepare(int w, int h, int ground, double scale, double dpr) {
    if (kind_ == None || w <= 0 || h <= 0) return;
    scale_ = scale; dpr_ = dpr; w_ = w / scale; h_ = h / scale; ground_ = ground / scale;
    makeSprites();
    still_ = canvas(w_, h_, [this](QPainter& g) {
        if (kind_ == Night) { fill(g, c(0x050507)); g.drawRect(QRectF(0, 0, w_, h_)); return; }
        sky(g);
        g.save(); g.translate(0, ground_ - kSceneH);
        if (kind_ == Christmas) christmas(g);
        if (kind_ == NewYear) city(g);
        if (kind_ == Chinese) pagodas(g);
        if (kind_ == Khmer) angkor(g);
        if (kind_ == Water) palace(g);
        if (kind_ == Day) field(g);
        if (kind_ == Moon) lake(g);
        g.restore();
        garland(g);
    });
    still_.setDevicePixelRatio(dpr);
    front_ = kind_ == Day || kind_ == Moon ? canvas(w_, kSceneH, [this](QPainter& g) { if (kind_ == Day) field(g); else lake(g); }) : QPixmap();
}

void HolidayArt::sky(QPainter& g) const {
    static const unsigned tones[7][3] = {{0x071521, 0x0E2A3A, 0x1D4759}, {0x070818, 0x12143A, 0x3A2560}, {0x2A060C, 0x4A0C15, 0x7D1A1C}, {0xFFF3D2, 0xFFEBC2, 0xFFD79A}, {0x04101F, 0x08274A, 0x1B5A86}, {0xA9DCFF, 0xD6EFFF, 0xFFF3D9}, {0x0A0720, 0x1B1448, 0x46307C}};
    const unsigned* t = tones[kind_ - Christmas];
    QLinearGradient gr(QPointF(0, 0), QPointF(0, ground_));
    gr.setColorAt(0, c(t[0])); gr.setColorAt(.5, c(t[1])); gr.setColorAt(1, c(t[2]));
    g.setPen(Qt::NoPen); g.setBrush(gr); g.drawRect(QRectF(0, 0, w_, h_));
    if (kind_ == Christmas || kind_ == NewYear || kind_ == Water)
        for (int i = 0; i < int(w_ / 8); i++) { fill(g, c(0xFFFFFF, .25 + rnd(i, 3) * .5)); dot(g, rnd(i, 1) * w_, rnd(i, 2) * std::max(80.0, ground_ - 120), .5 + rnd(i, 4) * .7); }
    if (kind_ == Christmas) {
        const double x = w_ * .84, y = ground_ - 226;
        disc(g, x, y, 66, {{0.0, c(0xFBEFC6, .3)}, {1.0, c(0xFBEFC6, 0)}});
        fill(g, c(0xFBEFC6)); dot(g, x, y, 21);
    }
    if (kind_ == Water) {                               // the festival is always at full moon
        const double x = w_ * .82, y = std::max(52.0, ground_ - 256);
        disc(g, x, y, 84, {{0.0, c(0xFFF3CF, .4)}, {1.0, c(0xFFF3CF, 0)}});
        fill(g, c(0xFFF3CF)); dot(g, x, y, 27);
        fill(g, c(0xB99B5A, .13)); dot(g, x - 8, y - 6, 6); dot(g, x + 9, y + 6, 8); dot(g, x - 4, y + 12, 4);
    }
}

void HolidayArt::land(QPainter& g, const QColor& q, double y, double amp, double shift) const {
    QPainterPath p; p.moveTo(0, kSceneH + 2);
    for (double x = 0; x <= w_ + 8; x += 8) p.lineTo(x, y + amp * std::sin((x + shift) / 400 * kTau) + amp * .45 * std::sin((x + shift) / 200 * kTau + 1));
    p.lineTo(w_ + 8, kSceneH + 2);
    shape(g, q, p);
}

void HolidayArt::christmas(QPainter& g) const {
    const double mid = (w_ - 400) / 2;                  // the 400 wide picture of the phone, once in the middle
    land(g, c(0x1C4152), 122, 9, 60);
    for (int i = 0; i * 27 < w_ + 27; i++) pine(g, i * 27 + rnd(i, 1) * 14, 124 + rnd(i, 2) * 8, 24 + rnd(i, 3) * 18, c(0x17414B), false);
    land(g, c(0x2C5C6D), 160, 7, 210);
    for (int side = 0; side < 2; side++)                 // more trees to both sides of a wide window
        for (int i = 0; ; i++) {
            const double off = 34 + i * 46 + rnd(i, 11 + side) * 18, x = side ? mid + 394 + off : mid + 30 - off;
            if (off > mid + 40) break;
            pine(g, x, 178 + rnd(i, 13 + side) * 8, 54 + rnd(i, 15 + side) * 44, c(i % 2 ? 0x15604D : 0x0E4A3C), true);
        }
    g.save(); g.translate(mid, 0);
    g.save(); g.translate(264, 128); cabin(g); g.restore();
    pine(g, 30, 176, 84, c(0x0E4A3C), true); pine(g, 72, 184, 58, c(0x15604D), true); pine(g, 362, 178, 92, c(0x0E4A3C), true); pine(g, 394, 186, 58, c(0x15604D), true);
    pine(g, 160, 184, 112, c(0x17694F), true);          // the big tree, with lights
    for (int i = 0; i < 15; i++) { const double k = i / 15.0; fill(g, c(kLights[i % 4])); dot(g, 160 + std::sin(i * 2.4) * 25 * (1 - k * .84), 178 - k * 76, 2.3); }
    star(g, 160, 90, 8, c(0xFFD36B));
    g.restore();
    land(g, c(0xE3F0F4), 188, 5, 130);
}

void HolidayArt::city(QPainter& g) const {
    // the year in lights: January to June this year, later the year that is coming
    const QDate d = QDate::currentDate();
    const QString year = QString::number(d.month() >= 7 ? d.year() + 1 : d.year());
    QFont f("Segoe UI"); f.setPixelSize(58); f.setBold(true);
    QPainterPath text; text.addText(QPointF(w_ / 2 - QFontMetricsF(f).horizontalAdvance(year) / 2, 54), f, year);
    QLinearGradient tg(QPointF(0, 10), QPointF(0, 56)); tg.setColorAt(0, c(0xFFF0C2)); tg.setColorAt(1, c(0xF2B33D));
    g.setPen(Qt::NoPen); g.setBrush(tg); g.drawPath(text);
    for (int layer = 0; layer < 2; layer++) {
        const QColor body = c(layer == 0 ? 0x2C2358 : 0x141433);
        double x = -6;
        for (int i = layer * 100; x < w_; i++) {
            const double bw = 22 + rnd(i, 1) * 20, bh = (layer == 0 ? 62 : 34) + rnd(i, 2) * 52, y0 = 178 - bh;
            fill(g, body); box(g, x, y0, x + bw, 182);
            const int top = int(rnd(i, 3) * 4);
            if (top == 0) { box(g, x + bw / 2 - 1, y0 - 14, x + bw / 2 + 1, y0); fill(g, c(0xFF6B8B)); dot(g, x + bw / 2, y0 - 14, 1.6); }
            if (top == 1) box(g, x + bw * .22, y0 - 7, x + bw * .78, y0);
            if (top == 2) { QPainterPath p; p.moveTo(x, y0 + 1); p.lineTo(x + bw / 2, y0 - 12); p.lineTo(x + bw, y0 + 1); shape(g, body, p); }
            if (layer == 1) {
                int n = 0;
                for (double wy = y0 + 6; wy < 172; wy += 8)
                    for (double wx = x + 4; wx < x + bw - 5; wx += 6.5, n++)
                        if (rnd(i * 31 + n, 5) > .5) { fill(g, rnd(n, i) > .3 ? c(0xFFD983, .8) : c(0x8FB8FF, .67)); box(g, wx, wy, wx + 3, wy + 4, .6); }
            }
            x += layer == 0 ? bw + 1 : bw + 3 + rnd(i, 4) * 6;
        }
    }
    QLinearGradient rv(QPointF(0, 178), QPointF(0, kSceneH)); rv.setColorAt(0, c(0x1B1A45)); rv.setColorAt(1, c(0x33265F));
    g.setPen(Qt::NoPen); g.setBrush(rv); g.drawRect(QRectF(0, 178, w_, kSceneH - 178 + 2));     // river with the lights in it
    for (int i = 0; i < int(w_ / 9); i++) {
        fill(g, c(i % 3 == 0 ? 0xFF8FC0 : 0xFFD36B, .2 + rnd(i, 8) * .35));
        const double y = 183 + rnd(i, 7) * 22, x = i * 9 + rnd(i, 6) * 8;
        box(g, x, y, x + 5 + rnd(i, 9) * 11, y + 1.3, .6);
    }
}

void HolidayArt::pagodas(QPainter& g) const {
    const double mid = (w_ - 400) / 2;
    disc(g, w_ / 2, 84, 96, {{0.0, c(0xFFC95E)}, {.6, c(0xF39A35)}, {.62, c(0xF39A35, 0)}});
    land(g, c(0x6B1418), 134, 15, 20); land(g, c(0x551016), 156, 10, 190);
    g.save(); g.translate(mid, 0);
    tower(g, 62, .56); tower(g, 338, .56); tower(g, 200, 1);
    for (int i = 0; 62 - (i + 1) * 104 > -mid - 20; i++) { const double k = i % 2 ? .56 : .42; tower(g, 62 - (i + 1) * 104, k); tower(g, 338 + (i + 1) * 104, k); }
    g.restore();
    const double rings[] = {17, 12.6, 8.2, 3.8};        // waves of lucky clouds
    g.save(); g.setClipRect(QRectF(0, 0, w_, kSceneH + 2));
    for (int row = 0; row < 3; row++)
        for (double x = row % 2 ? 17 : 0; x < w_ + 34; x += 34)
            for (int q = 0; q < 4; q++) { fill(g, c(q % 2 == 0 ? 0xF0B64E : 0x8C1A1E)); dot(g, x, 194 + row * 11, rings[q]); }
    g.restore();
    g.save(); g.translate(w_, 20); g.scale(1.25, 1.25);  // plum branch from the right edge
    QPainterPath a; a.moveTo(6, -6); a.quadTo(-30, 10, -58, 4); pen(g, c(0x2B0709), 4); g.drawPath(a);
    QPainterPath b; b.moveTo(-30, 6); b.quadTo(-46, 22, -70, 26); b.moveTo(-58, 4); b.quadTo(-76, -2, -88, 6); pen(g, c(0x2B0709), 2.4); g.drawPath(b);
    plum(g, -24, 2, 6.5); plum(g, -46, 17, 5.5); plum(g, -60, 2, 7); plum(g, -70, 26, 5); plum(g, -88, 6, 5); plum(g, -36, -4, 4.6);
    g.restore();
}

void HolidayArt::angkor(QPainter& g) const {
    const double mid = (w_ - 400) / 2;
    disc(g, w_ / 2, 92, 100, {{0.0, c(0xFFB648)}, {.58, c(0xFFC565)}, {.6, c(0xFFC565, 0)}});
    land(g, c(0xF0C77C), 140, 4, 0);
    g.save(); g.translate(mid, 0);
    temple(g, c(0xB9702F), c(0x7D4318));
    g.restore();
    fill(g, c(0x6FA34E));
    for (int i = 0; i * 16 < w_ + 16; i++) { const double x = i * 16; if (std::abs(x - w_ / 2) > 26) oval(g, x, 150, 11, 4 + rnd(i, 2) * 4); }
    g.save(); g.translate(mid, 0);
    palm(g, 26, 156, 92); palm(g, 50, 156, 66); palm(g, 366, 156, 80); palm(g, 390, 156, 104);
    for (int i = 0; 26 - 48 - i * 62 > -mid - 20; i++) { palm(g, -22 - i * 62 - rnd(i, 21) * 20, 156, 62 + rnd(i, 22) * 48); palm(g, 436 + i * 62 + rnd(i, 23) * 20, 156, 62 + rnd(i, 24) * 48); }
    g.restore();
    // pond: water, the temple upside down in it, lotus flowers
    QLinearGradient wt(QPointF(0, 153), QPointF(0, kSceneH)); wt.setColorAt(0, c(0x8ED0CF)); wt.setColorAt(1, c(0x3F9FB0));
    g.setPen(Qt::NoPen); g.setBrush(wt); g.drawRect(QRectF(0, 153, w_, kSceneH - 153 + 2));
    g.save(); g.setClipRect(QRectF(0, 153, w_, kSceneH - 153 + 2)); g.translate(mid, 306); g.scale(1, -1);
    temple(g, c(0x7DAFA2), c(0x6A9F98));
    g.restore();
    for (int i = 0; i < int(w_ / 12); i++) {
        fill(g, c(0xFFFFFF, .18 + rnd(i, 3) * .3));
        const double x = rnd(i, 4) * w_, y = 157 + rnd(i, 5) * 48;
        box(g, x, y, x + 10 + rnd(i, 6) * 22, y + 1.2, .6);
    }
    for (int i = 0; i * 62 < w_; i++) lotus(g, i * 62 + 14 + rnd(i, 31) * 34, 176 + rnd(i, 32) * 22, .6 + rnd(i, 33) * .5);
}

void HolidayArt::palace(QPainter& g) const {
    const double mid = (w_ - 400) / 2;                  // the 400 wide picture of the phone, once in the middle
    land(g, c(0x0E3355), 122, 7, 80);
    disc(g, w_ / 2, 128, 124, {{0.0, c(0xFFB648, .4)}, {1.0, c(0xFFB648, 0)}});
    g.save(); g.translate(mid, 0);
    for (int i = 0; 82 - (i + 1) * 118 > -mid - 40; i++) { sideHall(g, 82 - (i + 1) * 118); sideHall(g, 318 + (i + 1) * 118); }     // a wide window: more halls
    sideHall(g, 82); sideHall(g, 318);
    hall(g, 200, 142, 62, 24, 9); gable(g, 200, 119, 66, 28); gable(g, 200, 106, 46, 25); gable(g, 200, 92, 28, 21); spire(g, 200, 76, 9, 60);
    g.restore();
    fill(g, c(0xF2C871)); box(g, 0, 140, w_, 150);      // the long wall
    fill(g, c(0xB9702F)); box(g, 0, 139, w_, 141);
    fill(g, c(0xFFE9A8)); for (double x = 4; x < w_; x += 13) box(g, x, 143, x + 5, 150, 2);
    g.save(); g.translate(mid, 0);
    for (int i = 0; 23 - i * 118 > -mid - 40; i++) for (int d = 0; d < 2; d++) {
        const double x = d ? 377 + i * 118 : 23 - i * 118;
        nightPalm(g, x - 11, 150, 52 + rnd(i, 41 + d) * 14); nightPalm(g, x + 13, 150, 62 + rnd(i, 43 + d) * 12);
    }
    g.restore();
    fill(g, c(0x1A3E5C)); box(g, 0, 149, w_, 155);      // quay, then the river
    QLinearGradient wt(QPointF(0, 155), QPointF(0, kSceneH)); wt.setColorAt(0, c(0x10507C)); wt.setColorAt(1, c(0x0A3558));
    g.setPen(Qt::NoPen); g.setBrush(wt); g.drawRect(QRectF(0, 155, w_, kSceneH - 155 + 2));
    for (int i = 0; i < int(w_ / 8.7); i++) {           // the palace lights in the water
        const double x = i * 8.7 + rnd(i, 4) * 8, y = 158 + rnd(i, 5) * 44, near = std::max(0.0, 1 - std::abs(x - w_ / 2) / 220);
        fill(g, c(0xFFC45A, .12 + (.08 + near * .34) * rnd(i, 3))); box(g, x, y, x + 6 + rnd(i, 6) * 16, y + 1.4, .7);
    }
    for (double x = 4; x < w_; x += 22) {               // lamps
        pen(g, c(0x0B2239), 1); line(g, x, 154, x, 145);
        fill(g, c(0xFFD983, .33)); dot(g, x, 144, 4); fill(g, c(0xFFF0C2)); dot(g, x, 144, 1.5);
    }
}

int HolidayArt::swags() const { return std::max(3, int(std::lround(w_ / 92))); }
static double ropeY(double q) { return 34 * q * (1 - q); }

void HolidayArt::garland(QPainter& g) const {
    static const unsigned ropes[] = {0x3F7A66, 0x6A5FA8, 0xD9A441, 0xB9803A, 0x2F6E9C, 0x5F9F57, 0x6F5FAE};
    const int n = swags(); const double seg = w_ / n;
    QPainterPath rope; rope.moveTo(0, 0);
    for (int i = 0; i < n; i++) rope.quadTo((i + .5) * seg, 17, (i + 1) * seg, 0);
    pen(g, c(ropes[kind_ - Christmas]), 1.3); g.drawPath(rope);
    for (int i = 0; i < n * 3; i++) {
        const double q = (i % 3 + .5) / 3;
        g.save(); g.translate((i / 3 + q) * seg, ropeY(q)); g.rotate((.5 - q) * 40);
        if (kind_ == Christmas) { fill(g, c(0x3F7A66)); box(g, -1.8, -1, 1.8, 2.4, .8); fill(g, c(kLights[i % 4])); oval(g, 0, 6, 3.4, 4.8); }
        if (kind_ == NewYear) { if (i % 3 == 1) star(g, 0, 7, 6, c(0xFFD36B)); else { fill(g, c(0xFFE6A6)); dot(g, 0, 4, 2.6); } }
        if (kind_ == Chinese) { if (i % 3 == 1) lantern(g, 0, 7, .5); else { fill(g, c(kGold)); dot(g, 0, 2.5, 1.9); } }
        if (kind_ == Khmer) { QPainterPath p; p.moveTo(-7, -.6); p.lineTo(7, -.6); p.lineTo(0, 11); shape(g, c(kFlags[i % 4]), p); }
        if (kind_ == Water) { if (i % 3 == 1) { fill(g, c(0xFFE6A6)); dot(g, 0, 3, 2.2); } else paper(g, c(kPaper[i % 4])); }
        if (kind_ == Day) {                                 // two leaves, a flower in every bow
            static const unsigned petals[] = {0xFF8FB1, 0xFFC93C, 0x8FB8FF};
            QPainterPath a; a.moveTo(0, 0); a.quadTo(-9, -3, -12, 5); a.quadTo(-4, 7, 0, 0); shape(g, c(0x6DB463), a);
            QPainterPath b; b.moveTo(0, 0); b.quadTo(9, -3, 12, 5); b.quadTo(4, 7, 0, 0); shape(g, c(0x8CCB74), b);
            if (i % 3 == 1) flower(g, 0, 7, 5.6, petals[i / 3 % 3], 0xFFF6CF, .52);
        }
        if (kind_ == Moon) { if (i % 3 == 1) crescent(g, 2, 6, 5.6, 0xFFE3A3); else star(g, 0, 5, 4, c(i % 2 == 0 ? 0xFFF0C8 : 0xCBB8FF)); }
        g.restore();
    }
}

// ---------------------------------------------------------------- moving things
void HolidayArt::makeSprites() {
    sprites_.clear(); boats_.clear(); clouds_.clear();
    if (kind_ == Day) {
        clouds_.push_back(canvas(150, 64, [](QPainter& g) { cloud(g, 0xFFFFFF, 0xE6F4FF); }));
        clouds_.push_back(canvas(60, 88, [](QPainter& g) { balloon(g, 0xFF7D6B, 0xFFD45E); }));
        clouds_.push_back(canvas(60, 88, [](QPainter& g) { balloon(g, 0x4D9BF0, 0xFFFFFF); }));
    }
    if (kind_ == Moon) clouds_.push_back(canvas(150, 64, [](QPainter& g) { cloud(g, 0x8A78D8, 0x5A479C); }));
    if (kind_ == Water) for (int i = 0; i < 2; i++) boats_.push_back(canvas(170, 34, [i](QPainter& g) { boat(g, i == 1); }));
    auto add = [this](const std::function<void(QPainter&)>& paint) {
        sprites_.push_back(canvas(24, 24, [&](QPainter& g) { g.translate(12, 12); paint(g); }));
    };
    if (kind_ == Christmas) {
        add([](QPainter& g) { disc(g, 0, 0, 12, {{0.0, c(0xFFFFFF)}, {.35, c(0xFFFFFF, .95)}, {1.0, c(0xFFFFFF, 0)}}); });
        add([](QPainter& g) { pen(g, c(0xFFFFFF), 1.5); for (int i = 0; i < 6; i++) { g.rotate(60); line(g, 0, 0, 0, 10); line(g, -3, 8.5, 0, 5.5); line(g, 3, 8.5, 0, 5.5); } });
    }
    if (kind_ == Chinese) {
        add([](QPainter& g) { plum(g, 0, 0, 8); });
        add([](QPainter& g) { fill(g, c(0xFF96A6)); oval(g, 0, 0, 3.6, 6); });
        add([](QPainter& g) { lantern(g, 0, -2, .8); });
    }
    if (kind_ == Khmer) {
        add([](QPainter& g) {                           // rumdul, the national flower
            fill(g, c(0xE8B93A)); for (int i = 0; i < 3; i++) { g.save(); g.rotate(i * 120); oval(g, 0, -5.5, 4.6, 5.5); g.restore(); }
            fill(g, c(0xFFE08A)); dot(g, 0, 0, 4.4); fill(g, c(0xC98A1C)); dot(g, 0, 0, 1.7);
        });
        add([](QPainter& g) {                           // champey (frangipani)
            for (int i = 0; i < 5; i++) { g.save(); g.rotate(i * 72); fill(g, c(0xFFFFFF)); oval(g, 0, -5.6, 3.7, 5.6); fill(g, c(0xFFC93C)); oval(g, 0, -2.4, 1.9, 2.8); g.restore(); }
        });
        add([](QPainter& g) { fill(g, c(0xF07CA6)); oval(g, 0, 0, 3.8, 6.5); });
    }
    if (kind_ == Day) {                                     // petals
        add([](QPainter& g) { fill(g, c(0xFFB3C7)); oval(g, 0, 0, 3.6, 6.2); });
        add([](QPainter& g) { fill(g, c(0xFFFFFF)); oval(g, 0, 0, 3, 5.4); });
    }
    if (kind_ == Moon) add([](QPainter& g) { disc(g, 0, 0, 11, {{0.0, c(0xFFFBD0)}, {.16, c(0xFFE98A)}, {.3, c(0xD9F07A, .4)}, {1.0, c(0xD9F07A, 0)}}); });       // firefly
}

void HolidayArt::mark(QRegion* area, double x, double y, double r) const {
    const int k = int(std::ceil(r * scale_)) + 2;
    *area += QRect(int(std::floor(x * scale_)) - k, int(std::floor(y * scale_)) - k, 2 * k + 1, 2 * k + 1);
}

void HolidayArt::sprite(QPainter* g, QRegion* area, int n, double x, double y, double size, double deg, double alpha) const {
    if (area) mark(area, x, y, size * .71);
    if (!g) return;
    const QPixmap& pm = sprites_[size_t(n)];
    g->save(); g->translate(x, y); g->rotate(deg); g->setOpacity(alpha);
    g->drawPixmap(QRectF(-size / 2, -size / 2, size, size), pm, QRectF(0, 0, pm.width(), pm.height()));
    g->restore();
}

void HolidayArt::moving(QPainter* g, QRegion* area, double t) const {
    if (kind_ == None || still_.isNull()) return;
    if (g) { g->save(); g->setRenderHint(QPainter::Antialiasing); g->setRenderHint(QPainter::SmoothPixmapTransform); g->setClipRect(QRectF(0, 0, w_ * scale_, ground_ * scale_), Qt::IntersectClip); g->scale(scale_, scale_); }
    if (kind_ == Christmas) snow(g, area, t);
    if (kind_ == NewYear) { fireworks(g, area, t); confetti(g, area, t); }
    if (kind_ == Chinese) { lanterns(g, area, t); fall(g, area, t, std::min(30, int(w_ / 26))); }
    if (kind_ == Khmer) fall(g, area, t, std::min(44, int(w_ / 17)));
    if (kind_ == Water) { fireworks(g, area, t); river(g, area, t); }
    if (kind_ == Night) stars(g, area, t);
    if (kind_ == Day || kind_ == Moon) {
        if (kind_ == Day) daySky(g, area, t); else nightSky(g, area, t);
        if (g) g->drawPixmap(QRectF(0, ground_ - kSceneH, w_, kSceneH), front_, QRectF(0, 0, w_ * scale_ * dpr_, kSceneH * scale_ * dpr_));       // the land stands before the clouds
        if (kind_ == Day) dayAir(g, area, t); else nightAir(g, area, t);
    }
    twinkle(g, area, t);
    if (g) g->restore();
}

void HolidayArt::snow(QPainter* g, QRegion* area, double t) const {
    const int n = std::min(90, int(w_ * ground_ / 5000));
    for (int i = 0; i < n; i++) {
        const double z = rnd(i, 1);
        const double y = wrap(rnd(i, 2) * (ground_ + 30) + t * (20 + z * 40), ground_ + 30) - 15;
        const double x = wrap(rnd(i, 3) * (w_ + 30) + std::sin(t * (.35 + rnd(i, 4) * .6) + i) * (7 + z * 9) + t * 3, w_ + 30) - 15;
        if (z > .74) sprite(g, area, 1, x, y, 9 + z * 6, t * 24 + i * 40, .9);
        else sprite(g, area, 0, x, y, 3.5 + z * 6, 0, .55 + z * .4);
    }
}

void HolidayArt::fall(QPainter* g, QRegion* area, double t, int n) const {
    const int kinds = kind_ == Chinese ? 2 : 3;
    for (int i = 0; i < n; i++) {
        const double z = rnd(i, 1);
        const double y = wrap(rnd(i, 2) * (ground_ + 40) + t * (16 + z * 22), ground_ + 40) - 20;
        const double x = rnd(i, 3) * w_ + std::sin(t * (.5 + rnd(i, 4) * .5) + i * 2) * (14 + z * 14);
        sprite(g, area, i % kinds, x, y, 13 + z * 9, std::sin(t * .7 + i) * 70 + i * 50, .8 + z * .2);
    }
}

// Sky lanterns drifting up, with a warm flicker.
void HolidayArt::lanterns(QPainter* g, QRegion* area, double t) const {
    const int n = std::max(7, std::min(14, int(w_ / 60)));
    for (int i = 0; i < n; i++) {
        const double z = .45 + rnd(i, 1) * .55;
        const double y = ground_ + 30 - wrap(rnd(i, 2) * (ground_ + 70) + t * (9 + z * 12), ground_ + 70);
        const double x = (i + .5) / n * w_ + std::sin(t * .4 + i * 2.1) * 12;
        if (area) mark(area, x, y, 20 * z);
        if (g) { fill(*g, c(0xFFB04A, .13 + .05 * std::sin(t * 3 + i * 1.7))); dot(*g, x, y, 20 * z); }
        sprite(g, area, 2, x, y, 34 * z, std::sin(t * .8 + i) * 5, .95);
    }
}

void HolidayArt::fireworks(QPainter* g, QRegion* area, double t) const {
    const bool water = kind_ == Water;
    for (int slot = 0; slot < (water ? 3 : 5); slot++) {
        const double q = t / (3.4 + slot * .37) + slot * .27, k = q - std::floor(q);
        const int shot = int(std::floor(q)) * 7 + slot;
        const double x = w_ * (.08 + .84 * rnd(shot, 1));
        // three of five in the open sky right above the city, the rest higher up (seen between the cards)
        const double y = slot % 2 == 0 ? ground_ - (water ? 205 : 165) - 70 * rnd(shot, 2) : ground_ * (.14 + .4 * rnd(shot, 2));
        const QColor col = c(kBurst[int(rnd(shot, 3) * 6)]);
        if (k < .28) {                                  // rocket
            const double e = k / .28, from = ground_ - (water ? 64 : 34), ry = from + (y - from) * (1 - (1 - e) * (1 - e)), len = 16 * (1 - e) + 3;
            if (area) mark(area, x, ry + len / 2, len / 2 + 2);
            if (g) { pen(*g, c(0xFFE6A6, .75 * (1 - e * .5)), 1.6); line(*g, x, ry, x, ry + len); }
            continue;
        }
        const double e = (k - .28) / .72, left = 1 - e, rad = (38 + 34 * rnd(shot, 4)) * (1 - left * left * left), drop = 22 * e * e;
        if (area) mark(area, x, y + drop / 2, rad + drop / 2 + 9);
        if (!g) continue;
        QColor halo = col; halo.setAlphaF(.3 * left * left * left * left);
        fill(*g, halo); dot(*g, x, y, rad * .8 + 8);
        for (int ring = 0; ring < 2; ring++) {
            const double rr = ring == 0 ? rad : rad * .58, inner = rr * (.72 + e * .14); const int n = ring == 0 ? 20 : 12;
            QColor s = ring == 0 ? col : c(0xFFF0C2); s.setAlphaF(left);
            pen(*g, s, 2.2);
            for (int i = 0; i < n; i++) { const double a = i * kTau / n + ring * .2, cx = std::cos(a), cy = std::sin(a); line(*g, x + cx * inner, y + cy * inner + drop * .8, x + cx * rr, y + cy * rr + drop); }
        }
    }
}

void HolidayArt::confetti(QPainter* g, QRegion* area, double t) const {
    const int n = std::min(40, int(w_ / 20));
    for (int i = 0; i < n; i++) {
        const double y = wrap(rnd(i, 2) * (ground_ + 20) + t * (22 + rnd(i, 1) * 26), ground_ + 20) - 10, x = rnd(i, 3) * w_ + std::sin(t + i) * 12;
        if (area) mark(area, x, y, 5);
        if (!g) continue;
        g->save(); g->translate(x, y); g->rotate(t * 60 + i * 40); g->scale(1, std::cos(t * 2.4 + i));
        fill(*g, c(kBurst[i % 6], .75)); box(*g, -2, -3.5, 2, 3.5, 1);
        g->restore();
    }
}

// The bulbs of the garland glow one after the other.
void HolidayArt::twinkle(QPainter* g, QRegion* area, double t) const {
    if (kind_ != Christmas && kind_ != NewYear && kind_ != Water && kind_ != Moon) return;
    const int n = swags(); const double seg = w_ / n;
    if (area) *area += QRect(0, 0, int(std::ceil(w_ * scale_)), int(std::ceil(26 * scale_)));
    if (!g) return;
    for (int i = 0; i < n * 3; i++) {
        const double q = (i % 3 + .5) / 3, a = .5 + .5 * std::sin(t * 2 + i * 1.9);
        fill(*g, c(kind_ == Christmas ? kLights[i % 4] : kind_ == Water && i % 3 != 1 ? kPaper[i % 4] : 0xFFD36B, (kind_ == Moon ? .2 : .34) * a)); dot(*g, (i / 3 + q) * seg, ropeY(q) + 6, 9);
    }
}

// Water Festival: lotus floats with a candle drift to the left, two crews race to the right.
void HolidayArt::river(QPainter* g, QRegion* area, double t) const {
    const double top = ground_ - kSceneH;
    const int n = std::max(7, int(w_ / 52));
    for (int i = 0; i < n; i++) {
        const double z = rnd(i, 11), k = .55 + z * .5;
        const double x = w_ + 20 - wrap(rnd(i, 12) * (w_ + 40) + t * (5 + z * 5), w_ + 40), y = top + 163 + z * 36 + std::sin(t * 1.3 + i) * 1.1;
        if (area) mark(area, x, y - 4 * k, 13 * k);
        if (!g) continue;
        fill(*g, c(0xFFB648, .2 + .07 * std::sin(t * 6 + i * 2))); dot(*g, x, y - 5 * k, 11 * k);
        fill(*g, c(0xFFC45A, .35)); box(*g, x - 5 * k, y + 5 * k, x + 5 * k, y + 6.4 * k, .6);
        for (int q = -2; q < 3; q++) { g->save(); g->translate(x, y + 3 * k); g->rotate(q * 34); fill(*g, c(q % 2 == 0 ? 0xF394B7 : 0xE9729F)); oval(*g, 0, -5 * k, 2.4 * k, 5.4 * k); g->restore(); }
        fill(*g, c(0xFFF0C2)); oval(*g, x, y - 8.5 * k, 1.3 * k, (2.6 + .5 * std::sin(t * 9 + i)) * k);
    }
    for (int i = 0; i < 2 && boats_.size() == 2; i++) {
        const double span = w_ + 260, x = wrap(t * (i == 0 ? 26 : 30) + i * span * .46 + w_ * .25, span) - 200 + std::sin(t * 2.6 + i) * 3;
        const double y = top + (i == 0 ? 146 : 171) + std::sin(t * 2.2 + i * 2) * .9;
        if (area) *area += QRect(int(std::floor((x - 2) * scale_)) - 2, int(std::floor(y * scale_)) - 2, int(std::ceil(176 * scale_)) + 4, int(std::ceil(36 * scale_)) + 4);
        if (!g) continue;
        fill(*g, c(0xFFFFFF, .27)); oval(*g, x + 82, y + 28.5, 74, 1.6); fill(*g, c(0xFFFFFF, .4)); oval(*g, x + 158, y + 27.5, 9, 1.5);
        const QPixmap& pm = boats_[std::sin(t * 5.2 + i * 1.3) > 0 ? 1 : 0];
        g->drawPixmap(QRectF(x, y, 170, 34), pm, QRectF(0, 0, 170 * scale_ * dpr_, 34 * scale_ * dpr_));
    }
}

// AnajakVPN theme
void HolidayArt::advance(double t, int mood) {
    const double dt = std::min(.1, std::max(0.0, t - last_));
    last_ = t;
    travel_ += dt * (mood == 1 ? 6.0 : mood == 2 ? 1.6 : 1.0);
}

void HolidayArt::stars(QPainter* g, QRegion* area, double t) const {
    const int n = std::min(130, std::max(60, int(w_ * ground_ / 4500)));
    for (int i = 0; i < n; i++) {
        const double x = rnd(i, 1) * w_, y = ground_ - wrap(rnd(i, 2) * ground_ + travel_ * (2 + rnd(i, 5) * 9), ground_), r = .4 + rnd(i, 4) * 1.2;
        if (area) mark(area, x, y, r);
        if (g) { fill(*g, c(0xFFFFFF, .25 + .45 * std::abs(std::sin(t * 1.2 + rnd(i, 3) * 6.28)))); dot(*g, x, y, r); }
    }
}

void HolidayArt::nightPreview(QPainter& g, double w, double h) {
    fill(g, c(0x050507)); g.drawRect(QRectF(0, 0, w, h));
    for (int i = 0; i < 26; i++) { fill(g, c(0xFFFFFF, .3 + rnd(i, 3) * .4)); dot(g, rnd(i, 1) * w, rnd(i, 2) * h, .4 + rnd(i, 4) * .6); }
    pen(g, c(0xFFFFFF, .22), 1); g.setBrush(c(0x15171E));
    for (int i = 0; i < 2; i++) g.drawRoundedRect(QRectF(w * .08, h * (.12 + i * .26), w * .84, h * .21), 4, 4);
    g.drawRoundedRect(QRectF(-3, h * .7, w + 6, h * .5), 9, 9);
    const double x = w * .84, y = h * .855, q = h * .1;
    QLinearGradient gr(QPointF(x - q, y - q), QPointF(x + q, y + q)); gr.setColorAt(0, c(0xFF8A8A)); gr.setColorAt(1, c(0xEF4444));
    g.setPen(Qt::NoPen); g.setBrush(gr); dot(g, x, y, q);
    fill(g, c(0xFFD600)); box(g, w * .08, h * .8, w * .42, h * .845, 1.5);
    fill(g, c(0xFFFFFF, .4)); box(g, w * .08, h * .885, w * .3, h * .915, 1);
}

// ================================================================== Day: hills, sugar palms and a house on stilts by a flower field
void HolidayArt::field(QPainter& g) const {
    land(g, c(0xB9E0E4), 92, 13, 60); land(g, c(0xA3D8BD), 112, 11, 240); land(g, c(0x8CCD95), 132, 8, 20);
    const int tiles = std::max(1, int(std::lround(w_ / 400))); const double from = (w_ - tiles * 400.0) / 2;
    for (int n = 0; n < tiles; n++) {
        g.save(); g.translate(from + n * 400, 0);
        fill(g, c(0x74BD7C));
        for (int i = 0; i < 20; i++) oval(g, i * 21 + rnd(i, 1) * 8, 137 + 4 * std::sin(double(i)), 9 + rnd(i, 2) * 7, 6 + rnd(i, 3) * 5);
        palm(g, 40, 150, 74); palm(g, 64, 152, 54); palm(g, 318, 150, 66); palm(g, 362, 152, 88); palm(g, 384, 152, 60);
        house(g, 118, 154, 1, 0xD79A5B, 0xB4532F, 0x7A4A22, 0xFFF3CF);
        g.restore();
    }
    QLinearGradient gr(QPointF(0, 150), QPointF(0, kSceneH)); gr.setColorAt(0, c(0xA6D977)); gr.setColorAt(1, c(0x5FAE5C));
    g.setPen(Qt::NoPen); g.setBrush(gr); g.drawRect(QRectF(0, 150, w_, kSceneH - 150 + 2));
    for (int row = 0; row < 4; row++) {
        QPainterPath p;
        for (double x = 0; x <= w_ + 16; x += 16) { const QPointF at(x, 158 + row * row * 3.4 + row * 6 + 1.6 * std::sin(x / 60 + row)); if (x == 0) p.moveTo(at); else p.lineTo(at); }
        pen(g, c(0x7CC062, .4), 1.4 + row * .5); g.drawPath(p);
    }
    static const unsigned blooms[] = {0xFF8FB1, 0xFFD24A, 0xFFFFFF, 0xB79CFF};
    for (int i = 0; i * 11 < w_ + 11; i++) {
        const double x = i * 11 + rnd(i, 1) * 9, y = 186 + rnd(i, 2) * 20, ht = 6 + rnd(i, 3) * 6;
        QPainterPath p; p.moveTo(x, y); p.quadTo(x - 1, y - ht * .6, x - 3, y - ht); p.moveTo(x, y); p.quadTo(x + 1, y - ht * .6, x + 3.5, y - ht * .9);
        pen(g, c(0x4B9A4E), 1.5); g.drawPath(p);
        if (i % 3 == 0) flower(g, x, y - ht - 1, 3.7, blooms[std::min(3, int(rnd(i, 4) * 4))], 0xF59A1B, .49);
    }
}

void HolidayArt::picture(QPainter* g, QRegion* area, const QPixmap& pm, double x, double y, double w, double h, double alpha) const {
    if (area) *area += QRect(int(std::floor(x * scale_)) - 2, int(std::floor(y * scale_)) - 2, int(std::ceil(w * scale_)) + 5, int(std::ceil(h * scale_)) + 5);
    if (!g) return;
    g->save(); g->setOpacity(alpha); g->drawPixmap(QRectF(x, y, w, h), pm, QRectF(0, 0, pm.width(), pm.height())); g->restore();
}

void HolidayArt::drift(QPainter* g, QRegion* area, double t, double alpha) const {
    const int n = w_ > 700 ? 8 : 5;
    for (int i = 0; i < n; i++) {
        const double z = .5 + rnd(i, 1) * .6, cw = 150 * z;
        const double x = wrap((i + rnd(i, 2) * .5) / n * (w_ + cw) + t * (4 + z * 7), w_ + cw) - cw;
        picture(g, area, clouds_[0], x, ground_ * (.1 + .5 * wrap(i * .382 + .1, 1)), cw, 64 * z, alpha);
    }
}

// Behind the land: the sun, clouds, two hot-air balloons.
void HolidayArt::daySky(QPainter* g, QRegion* area, double t) const {
    const double x = w_ * .77, y = lightY();
    if (area) mark(area, x, y, 60);
    if (g) {
        fill(*g, c(0xFFD45E, .2)); dot(*g, x, y, 56 + 2 * std::sin(t * 1.4)); fill(*g, c(0xFFD45E, .25)); dot(*g, x, y, 45);
        pen(*g, c(0xFFB020), 4);
        for (int i = 0; i < 16; i++) { const double a = i * kTau / 16 + t * .13, ca = std::cos(a), sa = std::sin(a), r = i % 2 == 0 ? 50 : 45; line(*g, x + ca * 37, y + sa * 37, x + ca * r, y + sa * r); }
        fill(*g, c(0xFFC233)); dot(*g, x, y, 30); fill(*g, c(0xFFD45E)); dot(*g, x, y, 24);
    }
    drift(g, area, t, .95);
    for (int i = 0; i < 2; i++) {
        const double z = .62 + .3 * rnd(i, 7), bx = w_ * (i == 0 ? .3 : .56) + std::sin(t * .13 + i * 2) * w_ * .06, by = ground_ * (i == 0 ? .26 : .5) + std::sin(t * .4 + i * 1.7) * 12;
        picture(g, area, clouds_[size_t(1 + i)], bx - 30 * z, by, 60 * z, 88 * z, .96);
    }
}

// Before it: birds, loose petals in the wind, butterflies.
void HolidayArt::dayAir(QPainter* g, QRegion* area, double t) const {
    const double x0 = wrap(t * 24 + 120, w_ + 260) - 80, y0 = h_ * .2 + std::sin(t * .5) * 14;
    if (area) *area += QRect(int((x0 - 56) * scale_), int((y0 - 36) * scale_), int(72 * scale_) + 2, int(74 * scale_) + 2);
    if (g) {
        QPainterPath p;
        for (int i = 0; i < 5; i++) {
            const double x = x0 - std::abs(i - 2) * 17 - (i > 2 ? 6 : 0), y = y0 + (i - 2) * 13, q = std::sin(t * 7 + i * .9) * 4;
            p.moveTo(x - 7, y - q); p.quadTo(x - 3, y - 3, x, y); p.quadTo(x + 3, y - 3, x + 7, y - q);
        }
        pen(*g, c(0x4A6D92, .75), 1.7); g->drawPath(p);
    }
    const int n = std::min(24, int(std::lround(w_ / 42)));
    for (int i = 0; i < n; i++) {
        const double z = rnd(i, 1), y = wrap(rnd(i, 2) * (h_ + 40) + t * (13 + z * 16), h_ + 40) - 20, x = wrap(rnd(i, 3) * w_ + t * 7 + std::sin(t * .6 + i * 2) * 18, w_ + 30) - 15;
        sprite(g, area, i % 2, x, y, 15 + z * 9, std::sin(t * .8 + i) * 74 + i * 57, .88);
    }
    static const unsigned wings[] = {0xFF9D42, 0x5B8DF0, 0xF277A6, 0xFFCF3F};
    for (int i = 0; i < 4; i++) {
        const double x = wrap(rnd(i, 1) * w_ + t * (9 + i * 2) + std::sin(t * .9 + i) * 26, w_ + 30) - 15, y = ground_ - 45 - 60 * rnd(i, 2) + std::sin(t * 1.3 + i * 2) * 18, q = .25 + .75 * std::abs(std::sin(t * 8 + i));
        if (area) mark(area, x, y, 11);
        if (!g) continue;
        g->save(); g->translate(x, y); g->rotate(20 * std::sin(t + i));
        fill(*g, c(wings[i]));
        for (int d = -1; d < 2; d += 2) { oval(*g, d * 4.2 * q, -2.6, 4.2 * q, 4); oval(*g, d * 3 * q, 3, 3 * q, 2.9); }
        fill(*g, c(0x43332A)); box(*g, -.7, -4, .7, 4, .7);
        g->restore();
    }
}

// ================================================================== Night: a lake between dark hills, houses with their lights on
void HolidayArt::lake(QPainter& g) const {
    land(g, c(0x3B2C78), 84, 15, 130); land(g, c(0x2B2162), 108, 12, 300); land(g, c(0x211A50), 130, 8, 40);
    QLinearGradient wt(QPointF(0, 146), QPointF(0, kSceneH)); wt.setColorAt(0, c(0x4A3A90)); wt.setColorAt(1, c(0x1A1444));
    g.setPen(Qt::NoPen); g.setBrush(wt); g.drawRect(QRectF(0, 146, w_, kSceneH - 146 + 2));
    for (int i = 0; i < int(w_ / 10); i++) {
        const double x = rnd(i, 4) * w_, y = 151 + rnd(i, 5) * 54;
        fill(g, c(i % 4 == 0 ? 0xFFE3A3 : 0xCBB8FF, .1 + rnd(i, 3) * .22)); box(g, x, y, x + 8 + rnd(i, 6) * 24, y + 1.2, .6);
    }
    const unsigned dark = 0x0F0A2B, leaf = 0x18123F, leaf2 = 0x130E36;
    const int tiles = std::max(1, int(std::lround(w_ / 400))); const double from = (w_ - tiles * 400.0) / 2;
    for (int n = 0; n < tiles; n++) {
        g.save(); g.translate(from + n * 400, 0);
        fill(g, c(0x150F3A)); oval(g, 70, 150, 120, 9); oval(g, 372, 150, 86, 8);
        palm(g, 16, 150, 84, dark, leaf, leaf2); palm(g, 40, 150, 58, dark, leaf, leaf2); palm(g, 352, 150, 70, dark, leaf, leaf2); palm(g, 388, 150, 96, dark, leaf, leaf2);
        const double at[3][2] = {{92, 1}, {146, .78}, {318, .8}};
        for (const auto& h : at) {
            const double x = h[0], k = h[1];
            disc(g, x, 150 - 26 * k, 36 * k, {{0.0, c(0xFFCF70, .33)}, {1.0, c(0xFFCF70, 0)}});
            house(g, x, 151, k, 0x1C1545, dark, dark, 0xFFD36B);
            fill(g, c(0xFFD36B, .32));                          // its windows in the water
            for (int q = -9; q <= 9; q += 18) for (int i = 0; i < 4; i++) box(g, x + q * k - 4 + i * .6, 157 + i * 6, x + q * k + 4 - i * .6, 158.6 + i * 6, .8);
        }
        QPainterPath b; b.moveTo(214, 178); b.quadTo(238, 187, 264, 178); b.quadTo(260, 189, 250, 189); b.lineTo(228, 189); b.quadTo(218, 189, 214, 178); shape(g, c(dark), b);       // a boat with a lamp
        pen(g, c(dark), 1.6); line(g, 240, 180, 240, 164);
        disc(g, 240, 163, 15, {{0.0, c(0xFFCF70, .53)}, {1.0, c(0xFFCF70, 0)}});
        fill(g, c(0xFFE3A3)); dot(g, 240, 163, 2.6);
        g.restore();
    }
    for (int i = 0; i * 7 < w_ + 7; i++) {                      // reeds
        const double x = i * 7 + rnd(i, 1) * 6, ht = 8 + rnd(i, 2) * 15;
        QPainterPath p; p.moveTo(x, kSceneH); p.quadTo(x, kSceneH - ht * .6, x + (rnd(i, 3) - .5) * 8, kSceneH - ht);
        pen(g, c(0x120D33), 1.7); g.drawPath(p);
    }
}

// Behind the land: twinkling stars, the moon with stars on strings, faint clouds.
void HolidayArt::nightSky(QPainter* g, QRegion* area, double t) const {
    const int n = std::min(120, int(w_ * h_ / 4600));
    for (int i = 0; i < n; i++) {
        const double x = rnd(i, 1) * w_, y = rnd(i, 2) * std::max(80.0, ground_ - 110), r = .5 + std::pow(rnd(i, 4), 3) * 1.5;
        if (area) mark(area, x, y, r);
        if (g) { fill(*g, c(0xFFFFFF, .25 + .6 * std::abs(std::sin(t * (.35 + rnd(i, 3) * .7) + i)))); dot(*g, x, y, r); }
    }
    const double x = w_ * .77, y = lightY();
    if (area) mark(area, x, y, 100);
    if (g) {
        disc(*g, x, y, 95 + 4 * std::sin(t * 1.4), {{0.0, c(0xFFFFFF, .2)}, {.35, c(0xFFFFFF, .19)}, {1.0, c(0xFFFFFF, 0)}});
        crescent(*g, x, y, 32, 0xFFE3A3);
        fill(*g, c(0xD9A94F, .4)); dot(*g, x - 18, y - 2, 4); dot(*g, x - 11, y + 16, 5); dot(*g, x - 21, y + 10, 2.4);
        const double strings[] = {19, 25, 12};
        for (int i = 0; i < 3; i++) {
            g->save(); g->translate(x + 4 + i * 11, y - 27 + i * 5); g->rotate(5 * std::sin(t * 1.5 + i * 1.3));
            pen(*g, c(0xCBB8FF, .67), 1); line(*g, 0, 0, 0, strings[i]);
            star(*g, 0, strings[i] + 4, 5.4 - i * .8, c(i == 1 ? 0xCBB8FF : 0xFFD36B));
            g->restore();
        }
    }
    drift(g, area, t, .22);
}

// Before it: a shooting star now and then, fireflies.
void HolidayArt::nightAir(QPainter* g, QRegion* area, double t) const {
    const double q = t / 6.5; const int no = int(std::floor(q)); const double k = (q - std::floor(q)) * 6.5 / 1.1;
    if (k <= 1) {
        const double x = w_ * (.35 + .6 * rnd(no, 1)) - k * 230, y = h_ * (.1 + .25 * rnd(no, 2)) + k * 105;
        if (area) *area += QRect(int((x - 4) * scale_), int((y - 44) * scale_), int(98 * scale_) + 2, int(50 * scale_) + 2);
        if (g) for (int i = 0; i < 8; i++) { pen(*g, c(i < 2 ? 0xFFFFFF : 0xCBB8FF, std::sin(k * kPi) * (1 - i / 8.0)), 2); line(*g, x + i * 11, y - i * 5, x + (i + 1) * 11, y - (i + 1) * 5); }      // the tail fades out in steps
    }
    const int n = std::min(40, int(std::lround(w_ / 24)));
    for (int i = 0; i < n; i++) {
        const double a = std::sin(t * (.8 + rnd(i, 6)) + i * 1.9);
        if (a < .02) continue;
        const double x = rnd(i, 1) * w_ + std::sin(t * (.3 + rnd(i, 4) * .4) + i * 2) * 30, y = ground_ - 16 - rnd(i, 2) * 190 + std::sin(t * (.5 + rnd(i, 3) * .5) + i) * 20;
        sprite(g, area, 0, x, y, 13 + rnd(i, 5) * 12, 0, std::pow(a, .7));
    }
}

// ================================================================== HolidayPane
HolidayPane::HolidayPane(int footerHeight, QWidget* parent) : QWidget(parent), footer_(footerHeight) {
    setAttribute(Qt::WA_OpaquePaintEvent);               // paintEvent fills everything
    connect(&timer_, &QTimer::timeout, this, [this] { tick(); });
    connect(&Themes::instance(), &Themes::changed, this, [this] { sync(); update(); });
    clock_.start();
    sync();
}

void HolidayPane::sync() {
    const auto kind = HolidayArt::kindOf(Themes::instance().current().id);
    if (kind != art_.kind()) { art_ = HolidayArt(kind); stale_ = true; last_ = QRegion(); }
    moving_ = kind != HolidayArt::None && Themes::instance().effects();
    if (moving_ && isVisible()) { if (!timer_.isActive()) timer_.start(33); }
    else timer_.stop();
}

void HolidayPane::tick() {
    if (window()->isMinimized()) return;
    const int ms = window()->isActiveWindow() ? 33 : 100; // another program is in front: 10 frames a second are enough
    if (timer_.interval() != ms) timer_.setInterval(ms);
    t_ = clock_.elapsed() / 1000.0;
    art_.advance(t_, mood_);
    QRegion now;
    art_.moving(nullptr, &now, t_);
    QRegion dirty = now + last_;                         // where things are, and where they were
    last_ = now;
    if (covered) dirty -= covered();
    update(dirty);
}

void HolidayPane::paintEvent(QPaintEvent* e) {
    QPainter g(this);
    const Palette& p = Themes::instance().current();
    if (art_.kind() == HolidayArt::None) { g.fillRect(e->rect(), p.bg); return; }
    if (stale_) { art_.prepare(width(), height(), height() - footer_, 1.3, devicePixelRatioF()); stale_ = false; }
    g.drawPixmap(0, 0, art_.still());
    if (moving_ || art_.kind() == HolidayArt::Night || art_.kind() == HolidayArt::Water || art_.kind() == HolidayArt::Day || art_.kind() == HolidayArt::Moon) art_.moving(&g, nullptr, t_);   // these are not complete without it: standing still
}

void HolidayPane::resizeEvent(QResizeEvent* e) { QWidget::resizeEvent(e); stale_ = true; last_ = QRegion(); }
void HolidayPane::showEvent(QShowEvent* e) { QWidget::showEvent(e); sync(); }
void HolidayPane::hideEvent(QHideEvent* e) { QWidget::hideEvent(e); timer_.stop(); }
