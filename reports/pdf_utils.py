import os
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle


def _build_pdf(output_path, heading, subtitle, summary_rows, notes):
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        rightMargin=0.75 * inch,
        leftMargin=0.75 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.75 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'ZTTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=18,
        textColor=colors.HexColor('#0f172a'),
        spaceAfter=6,
    )
    sub_style = ParagraphStyle(
        'ZTSub',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        textColor=colors.HexColor('#475569'),
        spaceAfter=18,
    )
    sec_style = ParagraphStyle(
        'ZTSec',
        parent=styles['Heading3'],
        fontName='Helvetica-Bold',
        fontSize=12,
        textColor=colors.HexColor('#0284c7'),
        spaceBefore=14,
        spaceAfter=8,
    )

    elements = [
        Paragraph("ZERO//TRACE — AI THREAT INTELLIGENCE REPORT", sec_style),
        Paragraph(heading, title_style),
        Paragraph(subtitle, sub_style),
    ]

    table = Table(summary_rows, colWidths=[2.3 * inch, 4.4 * inch])
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 9.5),
        ('BACKGROUND', (0, 1), (0, -1), colors.HexColor('#f1f5f9')),
        ('FONTNAME', (0, 1), (0, -1), 'Helvetica-Bold'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('TOPPADDING', (0, 0), (-1, -1), 7),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 7),
        ('LEFTPADDING', (0, 0), (-1, -1), 8),
    ]))
    elements.append(table)
    elements.append(Spacer(1, 16))
    elements.append(Paragraph("Executive Security Assessment", sec_style))
    elements.append(Paragraph(notes, styles['Normal']))

    doc.build(elements)


def create_detection_pdf(scan, output_path):
    rows = [
        ['Field', 'Telemetry Value'],
        ['Traffic Flow File', scan.filename],
        ['Overall Detection Verdict', scan.overall_verdict],
        ['GNN Autoencoder Model', scan.model_used.job_name if scan.model_used else 'N/A'],
        ['Evaluated Graph Chunks', str(scan.total_chunks)],
        ['Malicious Chunks Flagged', f"{scan.malicious_chunks} / {scan.total_chunks}"],
        ['Normal Subgraphs Verified', str(scan.normal_chunks)],
        ['Mean Reconstruction Error', f"{scan.avg_anomaly_score:.4f}"],
        ['Operator', scan.uploaded_by.username if scan.uploaded_by else 'Unknown'],
        ['Analysis Timestamp (UTC)', scan.analyzed_at.strftime('%d %b %Y %H:%M')],
    ]
    verdict_note = (
        f"ALERT: {scan.malicious_chunks} of {scan.total_chunks} evaluated traffic subgraphs exceeded the self-supervised "
        f"autoencoder reconstruction threshold, indicating potential zero-day anomalous behavior. Immediate SOC triage is recommended."
        if scan.overall_verdict == 'MALICIOUS'
        else f"VERIFIED: Traffic flows in {scan.filename} remained within nominal latent boundaries across "
             f"{scan.normal_chunks} of {scan.total_chunks} evaluated graph chunks."
    )
    _build_pdf(
        output_path,
        heading=f"Detection Summary — {scan.filename}",
        subtitle="Self-Supervised Graph Neural Anomaly Investigation Archive",
        summary_rows=rows,
        notes=verdict_note,
    )


def create_training_pdf(job, output_path):
    rows = [
        ['Field', 'Training Specification'],
        ['Training Job Name', job.job_name],
        ['Dataset Profile', f"{job.dataset.name} ({job.dataset.dataset_type})"],
        ['Job Status', job.status],
        ['Autoencoder Epochs', str(job.epochs)],
        ['Accuracy', str(job.accuracy)],
        ['F1-Score', str(job.f1_score)],
        ['Precision / Recall', f"{job.precision_score} / {job.recall_score}"],
        ['Anomaly Threshold', str(job.anomaly_threshold)],
        ['Executed By', job.created_by.username if job.created_by else 'admin'],
        ['Execution Date (UTC)', job.created_at.strftime('%d %b %Y %H:%M')],
    ]
    note = (
        f"Self-supervised MLPRegressor autoencoder trained on k-NN structural flow representations from "
        f"'{job.dataset.name}'. Model artifact persisted and ready for zero-day inference operations."
    )
    _build_pdf(
        output_path,
        heading=f"Model Training Report — {job.job_name}",
        subtitle="Graph Representation Learning & Autoencoder Evaluation Record",
        summary_rows=rows,
        notes=note,
    )