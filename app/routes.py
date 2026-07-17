from flask import Blueprint, render_template, request, redirect, url_for, send_file, flash
from app.cve_search import search_cves
from app.threat_feed import fetch_all_threats
from app.models import add_bookmark, get_bookmarks, delete_bookmark
from app.pdf_report import generate_pdf
from app.email_alert import send_alert
from datetime import datetime

main = Blueprint('main', __name__)

@main.route('/')
def index():
    return render_template('index.html')

@main.route('/cve-search', methods=['GET', 'POST'])
def cve_search():
    results = []
    error = None
    keyword = request.args.get('keyword', '')
    severity = request.args.get('severity', '')

    if request.method == 'POST':
        keyword = request.form.get('keyword', '')
        severity = request.form.get('severity', '')

    if keyword:
        data = search_cves(keyword=keyword, severity=severity)
        if isinstance(data, dict) and "error" in data:
            error = data["error"]
        else:
            results = data

    return render_template('cve_search.html', results=results, error=error, keyword=keyword, severity=severity)

@main.route('/threat-feed')
def threat_feed():
    threats = fetch_all_threats()
    return render_template('threat_feed.html', threats=threats)

@main.route('/bookmarks')
def bookmarks():
    items = get_bookmarks()
    alert_sent = request.args.get('alert_sent')
    alert_error = request.args.get('alert_error')
    return render_template('bookmarks.html', bookmarks=items, alert_sent=alert_sent, alert_error=alert_error)

@main.route('/bookmark/add', methods=['POST'])
def add_bookmark_route():
    cve_id = request.form.get('cve_id')
    threat = request.form.get('threat')
    severity = request.form.get('severity')
    score = request.form.get('score')
    keyword = request.form.get('keyword', '')
    severity_filter = request.form.get('severity_filter', '')
    add_bookmark(cve_id, threat, severity, score)
    return redirect(url_for('main.cve_search', keyword=keyword, severity=severity_filter))

@main.route('/bookmark/delete/<cve_id>', methods=['POST'])
def delete_bookmark_route(cve_id):
    delete_bookmark(cve_id)
    return redirect(url_for('main.bookmarks'))

@main.route('/export-pdf')
def export_pdf():
    bookmarks = get_bookmarks()
    buffer = generate_pdf(bookmarks)
    filename = f"threat_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    return send_file(buffer, mimetype='application/pdf', as_attachment=True, download_name=filename)

@main.route('/send-alert', methods=['POST'])
def send_alert_route():
    receiver_email = request.form.get('receiver_email')
    bookmarks = get_bookmarks()
    if not bookmarks:
        return redirect(url_for('main.bookmarks', alert_error='No bookmarks to send'))
    success = send_alert(receiver_email, bookmarks)
    if success:
        return redirect(url_for('main.bookmarks', alert_sent=receiver_email))
    else:
        return redirect(url_for('main.bookmarks', alert_error='Failed to send email'))
