import os
import time
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_pdf_report(networks, global_score, filepath=None, comparison_data=None):
    """
    Génère le rapport PDF d'audit.
    `comparison_data` (optionnel) : dict {'time1', 'score1', 'time2', 'score2'}
    """
    # 1. Résolution d'un chemin ABSOLU propre et sécurisé
    if filepath is None:
        # Pointe par défaut vers 'wiss_app/output/rapport_audit_wiss.pdf'
        base_dir = Path(__file__).resolve().parent
        target_path = base_dir / "output" / "rapport_audit_wiss.pdf"
    else:
        target_path = Path(filepath).resolve()

    # 2. Création garantie de toute la arborescence de dossiers parents
    target_path.parent.mkdir(parents=True, exist_ok=True)

    # Convertit le Path en chaîne de caractères pour ReportLab
    pdf_destination = str(target_path)

    doc = SimpleDocTemplate(pdf_destination, pagesize=letter)
    story = []
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        'TitleStyle',
        parent=styles['Heading1'],
        fontSize=18,
        textColor=colors.HexColor('#151c2c'),
        spaceAfter=12,
    )
    story.append(Paragraph("🛡️ Rapport d'Audit de Sécurité Wi-Fi — WISS", title_style))
    story.append(Paragraph(f"<b>Date de génération :</b> {time.strftime('%d/%m/%Y %H:%M:%S')}", styles['Normal']))
    story.append(Paragraph(f"<b>Score Global de Sécurité :</b> {global_score}/100", styles['Normal']))

    if comparison_data:
        story.append(Spacer(1, 8))
        story.append(Paragraph(
            f"<b>Comparaison :</b> {comparison_data['time1']} (score {comparison_data['score1']}/100) "
            f"→ {comparison_data['time2']} (score {comparison_data['score2']}/100)",
            styles['Normal'],
        ))

    story.append(Spacer(1, 15))

    data = [["SSID", "BSSID", "Signal", "Sécurité", "Score", "Statut"]]
    for net in networks:
        status = ", ".join(net['anomalies']) if net.get('anomalies') else "Conforme"
        data.append([
            net.get('ssid', 'N/A'),
            net.get('bssid', 'N/A'),
            f"{net.get('signal_percent', 0)}%",
            net.get('akm', 'N/A'),
            str(net.get('score', 0)),
            status,
        ])

    t = Table(data)
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#151c2c')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
    ]))

    story.append(t)
    doc.build(story)
    
    return pdf_destination