from flask import Blueprint, render_template, request
from app.cve_search import search_cves

main = Blueprint('main', __name__)

@main.route('/')
def index():
    return render_template('index.html')

@main.route('/cve-search', methods=['GET', 'POST'])
def cve_search():
    results = []
    error = None
    keyword = ""
    severity = ""

    if request.method == 'POST':
        keyword = request.form.get('keyword', '')
        severity = request.form.get('severity', '')
        data = search_cves(keyword=keyword, severity=severity)

        if isinstance(data, dict) and "error" in data:
            error = data["error"]
        else:
            results = data

    return render_template('cve_search.html', results=results, error=error, keyword=keyword, severity=severity)
