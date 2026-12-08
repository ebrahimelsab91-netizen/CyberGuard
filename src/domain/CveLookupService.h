#pragma once
#include <QObject>
#include <QString>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <vector>

namespace CyberGuard {

struct CveRecord {
    QString cveId;
    QString description;
    double cvssScore = 0.0;
    QString baseSeverity;
    QString vectorString;
    QString publishedDate;
    QString referenceUrl;
};

class CveLookupService : public QObject {
    Q_OBJECT

public:
    explicit CveLookupService(QObject *parent = nullptr);
    ~CveLookupService() override = default;

    void searchCve(const QString &query, bool isArabic = false);

signals:
    void resultsReady(const std::vector<CveRecord> &records);
    void lookupError(const QString &errorMessage);

private slots:
    void onReplyFinished(QNetworkReply *reply);

private:
    QString trText(const QString &en, const QString &ar) const;

    QNetworkAccessManager *m_netManager = nullptr;
    bool m_isArabic = false;
};

} // namespace CyberGuard
