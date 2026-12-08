#pragma once
#include <QString>
#include <QTranslator>

namespace CyberGuard {

enum class AppLanguage { English, Arabic };

class LanguageManager {
public:
    static LanguageManager& instance();

    AppLanguage current() const { return m_lang; }
    void set(AppLanguage lang);
    bool isArabic() const { return m_lang == AppLanguage::Arabic; }

    QString text(const QString& en, const QString& ar) const {
        return isArabic() ? ar : en;
    }

private:
    LanguageManager() = default;
    ~LanguageManager() = default;
    LanguageManager(const LanguageManager&) = delete;
    LanguageManager& operator=(const LanguageManager&) = delete;

    AppLanguage m_lang = AppLanguage::English;
    QTranslator m_qtTranslator;
    bool m_translatorInstalled = false;
};

} // namespace CyberGuard
