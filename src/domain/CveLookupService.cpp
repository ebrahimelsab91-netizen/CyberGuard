#include "CveLookupService.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QUrl>
#include <QUrlQuery>

namespace CyberGuard {

CveLookupService::CveLookupService(QObject *parent)
    : QObject(parent), m_netManager(new QNetworkAccessManager(this)) {
    connect(m_netManager, &QNetworkAccessManager::finished, this, &CveLookupService::onReplyFinished);
}

QString CveLookupService::trText(const QString &en, const QString &ar) const {
    return m_isArabic ? ar : en;
}

void CveLookupService::searchCve(const QString &query, bool isArabic) {
    m_isArabic = isArabic;
    const QString trimmed = query.trimmed();
    if (trimmed.isEmpty()) {
        emit lookupError(trText(
            "Please enter a CVE ID (e.g. CVE-2021-44228) or a software keyword.",
            "يرجى إدخال رقم CVE (مثال: CVE-2021-44228) أو كلمة بحث مثل OpenSSL."));
        return;
    }

    QUrl url("https://services.nvd.nist.gov/rest/json/cves/2.0");
    QUrlQuery q;

    static const QRegularExpression cvePattern("^CVE-\\d{4}-\\d{4,}$", QRegularExpression::CaseInsensitiveOption);
    if (cvePattern.match(trimmed).hasMatch()) {
        q.addQueryItem("cveId", trimmed.toUpper());
    } else {
        q.addQueryItem("keywordSearch", trimmed);
        q.addQueryItem("resultsPerPage", "15");
    }
    url.setQuery(q);

    QNetworkRequest request(url);
    request.setHeader(QNetworkRequest::UserAgentHeader, "CyberGuard-Platform/1.0");
    m_netManager->get(request);
}

void CveLookupService::onReplyFinished(QNetworkReply *reply) {
    reply->deleteLater();

    const int statusCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    if (reply->error() != QNetworkReply::NoError) {
        if (statusCode == 403 || statusCode == 429) {
            emit lookupError(trText(
                "NVD API rate limit reached. Please wait a few seconds and try again.",
                "تم تجاوز حد الطلبات المؤقت لواجهة NVD API. انتظر بضع ثوانٍ وحاول مجدداً."));
        } else {
            emit lookupError(trText(
                QString("Failed to query NVD API: %1").arg(reply->errorString()),
                QString("تعذر الاتصال بقاعدة بيانات NVD: %1").arg(reply->errorString())));
        }
        return;
    }

    QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
    if (doc.isNull() || !doc.isObject()) {
        emit lookupError(trText(
            "Invalid JSON response received from NVD.",
            "استجابة غير صالحة من خادم NVD."));
        return;
    }

    std::vector<CveRecord> records;
    const QJsonArray vulns = doc.object()["vulnerabilities"].toArray();
    for (const QJsonValue &val : vulns) {
        const QJsonObject cveObj = val.toObject()["cve"].toObject();
        CveRecord rec;
        rec.cveId = cveObj["id"].toString();
        rec.publishedDate = cveObj["published"].toString().left(10);

        const QJsonArray descs = cveObj["descriptions"].toArray();
        for (const QJsonValue &d : descs) {
            QJsonObject dObj = d.toObject();
            if (dObj["lang"].toString() == "en") {
                rec.description = dObj["value"].toString();
                break;
            }
        }
        if (rec.description.isEmpty() && !descs.isEmpty()) {
            rec.description = descs.first().toObject()["value"].toString();
        }

        const QJsonObject metrics = cveObj["metrics"].toObject();
        QJsonObject cvssData;
        if (!metrics["cvssMetricV31"].toArray().isEmpty()) {
            cvssData = metrics["cvssMetricV31"].toArray().first().toObject()["cvssData"].toObject();
        } else if (!metrics["cvssMetricV30"].toArray().isEmpty()) {
            cvssData = metrics["cvssMetricV30"].toArray().first().toObject()["cvssData"].toObject();
        } else if (!metrics["cvssMetricV2"].toArray().isEmpty()) {
            QJsonObject v2 = metrics["cvssMetricV2"].toArray().first().toObject();
            cvssData = v2["cvssData"].toObject();
            rec.baseSeverity = v2["baseSeverity"].toString();
        }

        rec.cvssScore = cvssData["baseScore"].toDouble(0.0);
        if (rec.baseSeverity.isEmpty()) {
            rec.baseSeverity = cvssData["baseSeverity"].toString();
        }
        if (rec.baseSeverity.isEmpty()) {
            if (rec.cvssScore >= 9.0) rec.baseSeverity = "CRITICAL";
            else if (rec.cvssScore >= 7.0) rec.baseSeverity = "HIGH";
            else if (rec.cvssScore >= 4.0) rec.baseSeverity = "MEDIUM";
            else rec.baseSeverity = "LOW";
        }
        rec.vectorString = cvssData["vectorString"].toString();

        const QJsonArray refs = cveObj["references"].toArray();
        if (!refs.isEmpty()) {
            rec.referenceUrl = refs.first().toObject()["url"].toString();
        }

        if (!rec.cveId.isEmpty()) {
            records.push_back(rec);
        }
    }

    emit resultsReady(records);
}

} // namespace CyberGuard
