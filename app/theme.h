// 13 colour themes + 8 special themes with a scene: Day, Night, AnajakVPN and 5 holidays (same table as the phone app) with a 350 ms cross-fade.
#pragma once
#include <QColor>
#include <QObject>
#include <QSettings>
#include <QString>
#include <QVariantAnimation>
#include <vector>

struct Palette {
    QString id, name;
    QColor bg, card, card2, tx, mut, a, b;
    bool dark = true;
    // Text and icons on the a -> b gradient: dark on the bright gold of New Year / Chinese New Year / AnajakVPN, else white.
    QColor onAccent() const { return id == "newyear" || id == "chinese" || night() ? QColor("#3a1408") : QColor(255, 255, 255); }
    bool holiday() const { return id == "christmas" || id == "newyear" || id == "chinese" || id == "khmer" || id == "waterfest" || id == "day" || id == "night" || night(); }   // has a scene (holiday.h)
    // "AnajakVPN" (not the Night theme, id "night"): the look of the AnajakVPN app - also glass cards, a glossy red / amber / green button, coloured menu icons and its font.
    bool night() const { return id == "anajak"; }
    // Icon of a menu entry: its own colour in the AnajakVPN theme, else the accent.
    QColor navColor(const QString& icon) const {
        if (!night()) return a;
        if (icon == "servers") return QColor("#5b8cff");
        if (icon == "add") return QColor("#22d3ee");
        if (icon == "clipboard") return QColor("#38bdf8");
        if (icon == "qr") return QColor("#3ddc97");
        if (icon == "globe") return QColor("#2dd4bf");
        if (icon == "folder") return QColor("#f3b94d");
        if (icon == "bolt") return QColor("#ffd54a");
        if (icon == "palette") return QColor("#c084fc");
        if (icon == "sliders") return QColor("#f3b94d");
        return QColor("#5b8cff");
    }
    static QColor mix(const QColor& x, const QColor& y, qreal t) {
        return QColor::fromRgbF(x.redF() + (y.redF() - x.redF()) * t, x.greenF() + (y.greenF() - x.greenF()) * t, x.blueF() + (y.blueF() - x.blueF()) * t);
    }
    Palette mixed(const Palette& o, qreal t) const {
        Palette p = o;
        p.bg = mix(bg, o.bg, t); p.card = mix(card, o.card, t); p.card2 = mix(card2, o.card2, t);
        p.tx = mix(tx, o.tx, t); p.mut = mix(mut, o.mut, t); p.a = mix(a, o.a, t); p.b = mix(b, o.b, t);
        return p;
    }
};

class Themes : public QObject {
    Q_OBJECT
public:
    static Themes& instance() { static Themes t; return t; }
    const std::vector<Palette>& all() const { return all_; }
    const Palette& current() const { return cur_; }
    QString selectedId() const { return selected_; }
    // Snow, fireworks, lanterns and flowers of the holiday themes move (Theme > Moving effects).
    bool effects() const { return effects_; }
    void setEffects(bool on) { effects_ = on; QSettings("AJKVPN", "ui").setValue("holiday_fx", on); emit changed(); }
    void select(const QString& id, bool animate = true) {
        const Palette* to = nullptr;
        for (const auto& p : all_) if (p.id == id) to = &p;
        if (!to) return;
        selected_ = to->id;
        QSettings("AJKVPN", "ui").setValue("theme", selected_);
        if (anim_) anim_->stop();
        Palette from = cur_, target = *to;
        if (!animate) { cur_ = target; emit changed(); return; }
        if (!anim_) anim_ = new QVariantAnimation(this);
        anim_->disconnect();
        anim_->setDuration(350); anim_->setStartValue(0.0); anim_->setEndValue(1.0);
        connect(anim_, &QVariantAnimation::valueChanged, this, [this, from, target](const QVariant& v) { cur_ = from.mixed(target, v.toReal()); emit changed(); });
        connect(anim_, &QVariantAnimation::finished, this, [this, target]() { cur_ = target; emit changed(); });
        anim_->start();
    }
signals:
    void changed();
private:
    Themes() {
        auto p = [&](const char* id, const char* name, const char* bg, const char* card, const char* card2, const char* tx, const char* mut, const char* a, const char* b, bool dark) {
            all_.push_back(Palette{id, name, QColor(bg), QColor(card), QColor(card2), QColor(tx), QColor(mut), QColor(a), QColor(b), dark});
        };
        p("midnight", "Midnight", "#0b0f1a", "#141a2b", "#1a2238", "#eef1fb", "#8791b1", "#7c5cff", "#22d3ee", true);
        p("ocean", "Ocean", "#08141f", "#0f2233", "#15304a", "#e9f5ff", "#7fa3bd", "#0ea5e9", "#2dd4bf", true);
        p("sunset", "Sunset", "#1a0f14", "#261820", "#33202b", "#fff1ec", "#b98d94", "#ff6b6b", "#ffb347", true);
        p("forest", "Forest", "#0a1410", "#11211a", "#183027", "#ecfaf2", "#82a894", "#22c55e", "#84cc16", true);
        p("rose", "Rose", "#190d17", "#251425", "#331c33", "#ffeef8", "#b48aa8", "#ec4899", "#fb7185", true);
        p("aurora", "Aurora", "#0a1020", "#121a33", "#1a2447", "#eef2ff", "#8b98c9", "#10b981", "#6366f1", true);
        p("lavender", "Lavender", "#14111f", "#1e1930", "#292242", "#f3efff", "#9d92c4", "#a78bfa", "#e879f9", true);
        p("amoled", "AMOLED", "#000000", "#0e0e10", "#17171a", "#ffffff", "#8a8a93", "#8b5cf6", "#06b6d4", true);
        p("slate", "Slate", "#0f1115", "#181b21", "#21252d", "#eceff4", "#8c94a3", "#5b6b85", "#7b93b8", true);
        p("light", "Light", "#f2f4fb", "#ffffff", "#eef1fb", "#141a2b", "#6b7597", "#7c5cff", "#22d3ee", false);
        p("cloud", "Cloud", "#eef6ff", "#ffffff", "#e3effd", "#0f2a43", "#607b96", "#2563eb", "#06b6d4", false);
        p("peach", "Peach", "#fff4ee", "#ffffff", "#ffe9de", "#3b1f14", "#94705f", "#ff7a45", "#ff4d8d", false);
        p("mint", "Mint", "#eefaf4", "#ffffff", "#def5e9", "#12332a", "#5f8a78", "#10b981", "#06b6d4", false);
        p("day", "Day", "#d6efff", "#ffffff", "#e8f3fd", "#12294a", "#486482", "#1d5be0", "#1a8fe0", false);
        p("night", "Night", "#0d0926", "#1e1746", "#2a2160", "#f5f1ff", "#b0a6d8", "#8a63ff", "#b45cf5", true);
        p("anajak", "AnajakVPN", "#050507", "#14151b", "#1a202b", "#f2f5fa", "#8c95a8", "#f3b94d", "#ffd54a", true);
        p("christmas", "Christmas", "#0b1f2c", "#14323f", "#1c4353", "#f2f8fa", "#a3bec8", "#f0485d", "#f4694f", true);
        p("newyear", "New Year", "#0c0e26", "#191b40", "#252857", "#f6f3ff", "#a9a6d0", "#ffd36b", "#ff7ab8", true);
        p("chinese", "Chinese New Year", "#3a0a11", "#58131b", "#701c24", "#fff3e0", "#e0ad9d", "#ffc64d", "#ff8f45", true);
        p("khmer", "Khmer New Year", "#fff0cf", "#ffffff", "#fff1d6", "#43210c", "#855f3f", "#d9541e", "#d63a7a", false);
        p("waterfest", "Water Festival", "#071c33", "#0f2c4a", "#173b5f", "#eff8ff", "#9dbdd8", "#1c9fd2", "#2f6fe8", true);
        effects_ = QSettings("AJKVPN", "ui").value("holiday_fx", true).toBool();
        selected_ = QSettings("AJKVPN", "ui").value("theme", "light").toString();   // first install: Light, like the phone app
        cur_ = all_[9];
        for (const auto& x : all_) if (x.id == selected_) cur_ = x;
        selected_ = cur_.id;
    }
    std::vector<Palette> all_;
    Palette cur_;
    QString selected_;
    bool effects_ = true;
    QVariantAnimation* anim_ = nullptr;
};

// Bold text painted by hand. The AnajakVPN theme's font (Dangrek) has one weight, which is already heavy: Windows must not thicken it.
inline bool boldOk() { return !Themes::instance().current().night(); }
