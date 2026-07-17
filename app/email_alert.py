import smtplib
import os
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from dotenv import load_dotenv
from datetime import datetime

load_dotenv()

EMAIL_SENDER = os.getenv('EMAIL_SENDER')
EMAIL_PASSWORD = os.getenv('EMAIL_PASSWORD')

def send_alert(receiver_email, bookmarks):
    try:
        msg = MIMEMultipart('alternative')
        msg['Subject'] = f"🚨 Threat Intelligence Alert — {datetime.now().strftime('%Y-%m-%d')}"
        msg['From'] = EMAIL_SENDER
        msg['To'] = receiver_email

        # Build CVE rows for email
        rows = ""
        severity_colors = {
            'CRITICAL': '#fc8181',
            'HIGH':     '#f6ad55',
            'MEDIUM':   '#f6e05e',
            'LOW':      '#68d391',
            'N/A':      '#4a5568'
        }

        for b in bookmarks:
            sev_color = severity_colors.get(b['severity'], '#4a5568')
            rows += f"""
            <tr>
                <td style="padding:10px 12px; border-bottom:1px solid #1a2332; font-family:'Courier New',monospace; color:#63b3ed; font-size:12px;">
                    <a href="https://nvd.nist.gov/vuln/detail/{b['cve_id']}" style="color:#63b3ed; text-decoration:none;">{b['cve_id']}</a>
                </td>
                <td style="padding:10px 12px; border-bottom:1px solid #1a2332;">
                    <span style="background:rgba(255,255,255,0.05); color:{sev_color}; padding:2px 8px; border-radius:10px; font-size:11px; font-family:'Courier New',monospace;">{b['severity']}</span>
                </td>
                <td style="padding:10px 12px; border-bottom:1px solid #1a2332; color:#e2e8f0; font-family:'Courier New',monospace; font-size:12px;">{b['score']}</td>
                <td style="padding:10px 12px; border-bottom:1px solid #1a2332; color:#718096; font-size:12px;">{b['threat'][:80]}...</td>
                <td style="padding:10px 12px; border-bottom:1px solid #1a2332; color:#4a5568; font-size:11px; font-family:'Courier New',monospace;">{str(b['date_added'])[:10]}</td>
            </tr>
            """

        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for b in bookmarks:
            if b['severity'] in severity_counts:
                severity_counts[b['severity']] += 1

        html = f"""
        <!DOCTYPE html>
        <html>
        <head><meta charset="UTF-8"></head>
        <body style="margin:0; padding:0; background:#080c10; font-family:Arial,sans-serif;">
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#080c10; padding:30px 0;">
                <tr>
                    <td align="center">
                        <table width="680" cellpadding="0" cellspacing="0" style="background:#0d1117; border:1px solid #1a2332; border-radius:8px; overflow:hidden;">

                            <!-- Header -->
                            <tr>
                                <td style="background:#080c10; padding:24px 30px; border-bottom:3px solid #00ff88;">
                                    <table width="100%">
                                        <tr>
                                            <td>
                                                <span style="font-family:'Courier New',monospace; font-size:20px; color:#00ff88; font-weight:bold; letter-spacing:2px;">THREAT</span>
                                                <span style="font-family:'Courier New',monospace; font-size:20px; color:#ffffff; font-weight:bold; letter-spacing:2px;">INTEL</span>
                                                <br>
                                                <span style="font-family:'Courier New',monospace; font-size:10px; color:#4a5568; letter-spacing:3px;">SECURITY ALERT NOTIFICATION</span>
                                            </td>
                                            <td align="right">
                                                <span style="background:rgba(0,255,136,0.1); color:#00ff88; font-family:'Courier New',monospace; font-size:11px; padding:4px 12px; border-radius:20px; border:1px solid rgba(0,255,136,0.3);">● LIVE ALERT</span>
                                                <br><br>
                                                <span style="color:#4a5568; font-size:11px;">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</span>
                                            </td>
                                        </tr>
                                    </table>
                                </td>
                            </tr>

                            <!-- Summary boxes -->
                            <tr>
                                <td style="padding:24px 30px; border-bottom:1px solid #1a2332;">
                                    <p style="color:#4a5568; font-family:'Courier New',monospace; font-size:10px; letter-spacing:3px; margin:0 0 16px 0;">EXECUTIVE SUMMARY</p>
                                    <table width="100%" cellspacing="8">
                                        <tr>
                                            <td align="center" style="background:#080c10; border:1px solid #1a2332; border-top:2px solid #63b3ed; border-radius:4px; padding:12px;">
                                                <div style="font-family:'Courier New',monospace; font-size:22px; color:#63b3ed; font-weight:bold;">{len(bookmarks)}</div>
                                                <div style="font-size:9px; color:#4a5568; letter-spacing:2px;">TOTAL CVEs</div>
                                            </td>
                                            <td align="center" style="background:#080c10; border:1px solid #1a2332; border-top:2px solid #fc8181; border-radius:4px; padding:12px;">
                                                <div style="font-family:'Courier New',monospace; font-size:22px; color:#fc8181; font-weight:bold;">{severity_counts['CRITICAL']}</div>
                                                <div style="font-size:9px; color:#4a5568; letter-spacing:2px;">CRITICAL</div>
                                            </td>
                                            <td align="center" style="background:#080c10; border:1px solid #1a2332; border-top:2px solid #f6ad55; border-radius:4px; padding:12px;">
                                                <div style="font-family:'Courier New',monospace; font-size:22px; color:#f6ad55; font-weight:bold;">{severity_counts['HIGH']}</div>
                                                <div style="font-size:9px; color:#4a5568; letter-spacing:2px;">HIGH</div>
                                            </td>
                                            <td align="center" style="background:#080c10; border:1px solid #1a2332; border-top:2px solid #f6e05e; border-radius:4px; padding:12px;">
                                                <div style="font-family:'Courier New',monospace; font-size:22px; color:#f6e05e; font-weight:bold;">{severity_counts['MEDIUM']}</div>
                                                <div style="font-size:9px; color:#4a5568; letter-spacing:2px;">MEDIUM</div>
                                            </td>
                                            <td align="center" style="background:#080c10; border:1px solid #1a2332; border-top:2px solid #68d391; border-radius:4px; padding:12px;">
                                                <div style="font-family:'Courier New',monospace; font-size:22px; color:#68d391; font-weight:bold;">{severity_counts['LOW']}</div>
                                                <div style="font-size:9px; color:#4a5568; letter-spacing:2px;">LOW</div>
                                            </td>
                                        </tr>
                                    </table>
                                </td>
                            </tr>

                            <!-- CVE Table -->
                            <tr>
                                <td style="padding:24px 30px;">
                                    <p style="color:#4a5568; font-family:'Courier New',monospace; font-size:10px; letter-spacing:3px; margin:0 0 16px 0;">BOOKMARKED VULNERABILITIES</p>
                                    <table width="100%" cellpadding="0" cellspacing="0" style="border:1px solid #1a2332; border-radius:4px; overflow:hidden;">
                                        <tr style="background:#161b22;">
                                            <th style="padding:10px 12px; text-align:left; font-family:'Courier New',monospace; font-size:10px; color:#00ff88; letter-spacing:2px; font-weight:bold;">CVE ID</th>
                                            <th style="padding:10px 12px; text-align:left; font-family:'Courier New',monospace; font-size:10px; color:#00ff88; letter-spacing:2px; font-weight:bold;">SEVERITY</th>
                                            <th style="padding:10px 12px; text-align:left; font-family:'Courier New',monospace; font-size:10px; color:#00ff88; letter-spacing:2px; font-weight:bold;">SCORE</th>
                                            <th style="padding:10px 12px; text-align:left; font-family:'Courier New',monospace; font-size:10px; color:#00ff88; letter-spacing:2px; font-weight:bold;">DESCRIPTION</th>
                                            <th style="padding:10px 12px; text-align:left; font-family:'Courier New',monospace; font-size:10px; color:#00ff88; letter-spacing:2px; font-weight:bold;">DATE</th>
                                        </tr>
                                        {rows}
                                    </table>
                                </td>
                            </tr>

                            <!-- Footer -->
                            <tr>
                                <td style="padding:16px 30px; border-top:1px solid #1a2332; background:#080c10;">
                                    <p style="color:#2d3748; font-family:'Courier New',monospace; font-size:10px; margin:0; text-align:center;">
                                        THREAT INTELLIGENCE AGGREGATOR — FOR SOC ANALYST USE ONLY
                                    </p>
                                </td>
                            </tr>

                        </table>
                    </td>
                </tr>
            </table>
        </body>
        </html>
        """

        msg.attach(MIMEText(html, 'html'))

        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as server:
            server.login(EMAIL_SENDER, EMAIL_PASSWORD)
            server.sendmail(EMAIL_SENDER, receiver_email, msg.as_string())

        return True

    except Exception as e:
        print(f"Email error: {e}")
        return False
