import os
import json
from django.conf import settings
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from training.models import TrainingJob
from .models import TrafficScan
from ml_engine.pipeline import run_zero_day_inference


def _is_admin(user):
    return user.role == 'admin' or user.is_superuser


@login_required
def upload_traffic(request):
    completed_models = TrainingJob.objects.filter(status='COMPLETED')

    if request.method == 'POST':
        csv_file = request.FILES.get('file')
        model_id = request.POST.get('model_id')

        if not csv_file or not csv_file.name.lower().endswith('.csv'):
            messages.error(request, 'Please upload a valid .csv network traffic file.')
            return redirect('detection_upload')

        model_job = completed_models.filter(pk=model_id).first()
        if not model_job or not model_job.model_path:
            messages.error(request, 'Please select a valid completed GNN model.')
            return redirect('detection_upload')

        model_abs_path = os.path.join(settings.MEDIA_ROOT, model_job.model_path)
        if not os.path.isfile(model_abs_path):
            messages.error(request, 'Trained model artifact not found on disk. Please retrain the model.')
            return redirect('detection_upload')

        scan = TrafficScan.objects.create(
            filename=csv_file.name,
            file=csv_file,
            model_used=model_job,
            uploaded_by=request.user,
        )

        try:
            result = run_zero_day_inference(scan.file.path, model_abs_path, num_chunks=20)
            scan.total_chunks = result['total_chunks']
            scan.malicious_chunks = result['malicious_chunks']
            scan.normal_chunks = result['normal_chunks']
            scan.avg_anomaly_score = result['avg_anomaly_score']
            scan.overall_verdict = result['overall_verdict']
            scan.topology_data = result['topology']
            scan.save()
            messages.success(request, f"Zero-day threat scan completed for '{scan.filename}'.")
            return redirect('detection_result', pk=scan.id)
        except Exception as exc:
            scan.delete()
            messages.error(request, f"Threat scan failed: {exc}")
            return redirect('detection_upload')

    return render(request, 'detection/upload.html', {'models': completed_models})


@login_required
def detection_history(request):
    if _is_admin(request.user):
        scans = TrafficScan.objects.select_related('model_used', 'uploaded_by').all()
    else:
        scans = TrafficScan.objects.select_related('model_used').filter(uploaded_by=request.user)

    return render(request, 'detection/history.html', {'scans': scans})


@login_required
def detection_result(request, pk):
    scan = get_object_or_404(TrafficScan.objects.select_related('model_used', 'uploaded_by'), pk=pk)
    if not _is_admin(request.user) and scan.uploaded_by != request.user:
        messages.warning(request, 'You do not have clearance to inspect another operator’s scan.')
        return redirect('detection_history')

    context = {
        'scan': scan,
        'topology_json': json.dumps(scan.topology_data or {}),
    }
    return render(request, 'detection/result_detail.html', context)