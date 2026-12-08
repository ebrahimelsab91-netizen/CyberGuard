#include "LanguageManager.h"
#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QLibraryInfo>

namespace CyberGuard {

LanguageManager& LanguageManager::instance() {
    static LanguageManager inst;
    return inst;
}

void LanguageManager::set(AppLanguage lang) {
    m_lang = lang;

    if (!qApp) {
        return;
    }

    const bool arabic = (m_lang == AppLanguage::Arabic);
    qApp->setLayoutDirection(arabic ? Qt::RightToLeft : Qt::LeftToRight);

    if (arabic) {
        if (!m_translatorInstalled) {
            const QString appTranslations = QCoreApplication::applicationDirPath() + "/translations";
            const QString qtTranslations = QLibraryInfo::path(QLibraryInfo::TranslationsPath);

            bool loaded = m_qtTranslator.load("qtbase_ar", appTranslations);
            if (!loaded) {
                loaded = m_qtTranslator.load("qtbase_ar", qtTranslations);
            }
            if (loaded) {
                qApp->installTranslator(&m_qtTranslator);
                m_translatorInstalled = true;
            }
        }
    } else if (m_translatorInstalled) {
        qApp->removeTranslator(&m_qtTranslator);
        m_translatorInstalled = false;
    }
}

} // namespace CyberGuard
