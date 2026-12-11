import os
from django.conf import settings
from django.http import FileResponse, Http404
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from detection.models import TrafficScan
from training.models import TrainingJob
from .models import IntelReport
from .pdf_utils import create_detection_pdf, create_training_pdf


def _is_admin(user):
    return user.role == 'admin' or user.is_superuser


@login_required
def report_list(request):
    if _is_admin(request.user):
        reports = IntelReport.objects.select_related('generated_by').all()
    else:
        reports = IntelReport.objects.select_related('generated_by').filter(generated_by=request.user)

    return render(request, 'reports/report_list.html', {'reports': reports})


@login_required
def generate_detection_report(request, scan_id):
    scan = get_object_or_404(TrafficScan, pk=scan_id)
    if not _is_admin(request.user) and scan.uploaded_by != request.user:
        messages.warning(request, 'Access denied for this scan report.')
        return redirect('report_list')

    rel_path = f"reports/detection_report_{scan.id}.pdf"
    abs_path = os.path.join(settings.MEDIA_ROOT, rel_path)
    create_detection_pdf(scan, abs_path)

    report, _ = IntelReport.objects.update_or_create(
        title=f"Detection Report - {scan.filename}",
        report_type='DETECTION SUMMARY',
        defaults={'generated_by': request.user, 'file': rel_path},
    )
    messages.success(request, f"PDF security report generated for '{scan.filename}'.")
    return redirect('download_report', pk=report.id)


@login_required
def generate_training_report(request, job_id):
    if not _is_admin(request.user):
        return redirect('dashboard')

    job = get_object_or_404(TrainingJob, pk=job_id)
    rel_path = f"reports/training_report_{job.id}.pdf"
    abs_path = os.path.join(settings.MEDIA_ROOT, rel_path)
    create_training_pdf(job, abs_path)

    report, _ = IntelReport.objects.update_or_create(
        title=f"Training Report - {job.job_name}",
        report_type='MODEL TRAINING',
        defaults={'generated_by': request.user, 'file': rel_path},
    )
    messages.success(request, f"Training PDF report generated for '{job.job_name}'.")
    return redirect('download_report', pk=report.id)


@login_required
def download_report(request, pk):
    report = get_object_or_404(IntelReport, pk=pk)
    if not _is_admin(request.user) and report.generated_by != request.user:
        raise Http404("Report not found.")

    abs_path = os.path.join(settings.MEDIA_ROOT, report.file.name)
    if not os.path.isfile(abs_path):
        raise Http404("PDF file missing on disk.")

    return FileResponse(open(abs_path, 'rb'), as_attachment=True, filename=os.path.basename(abs_path))