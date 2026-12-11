import os
from django.conf import settings
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from datasets.models import TrafficDataset
from .models import TrainingJob
from ml_engine.pipeline import train_self_supervised_model


def _is_admin(user):
    return user.role == 'admin' or user.is_superuser


@login_required
def training_list(request):
    if not _is_admin(request.user):
        messages.warning(request, 'Admin clearance required to access Model Training Lab.')
        return redirect('dashboard')

    jobs = TrainingJob.objects.select_related('dataset').all()
    datasets = TrafficDataset.objects.filter(status='READY')
    return render(request, 'training/training_list.html', {'jobs': jobs, 'datasets': datasets})


@login_required
def start_training(request):
    if not _is_admin(request.user):
        return redirect('dashboard')

    if request.method == 'POST':
        job_name = request.POST.get('job_name', '').strip()
        dataset_id = request.POST.get('dataset_id')
        epochs = max(20, min(200, int(request.POST.get('epochs', 60) or 60)))

        dataset = get_object_or_404(TrafficDataset, pk=dataset_id)
        if not job_name:
            job_name = f"{dataset.name} Run"

        job = TrainingJob.objects.create(
            job_name=job_name,
            dataset=dataset,
            epochs=epochs,
            status='RUNNING',
            progress=25,
            created_by=request.user,
        )

        model_rel_path = f"models/gnn_autoencoder_job_{job.id}.joblib"
        model_abs_path = os.path.join(settings.MEDIA_ROOT, model_rel_path)

        try:
            results = train_self_supervised_model(
                csv_path=dataset.file.path,
                model_save_path=model_abs_path,
                k_neighbors=dataset.k_neighbors,
                epochs=epochs,
            )
            job.status = 'COMPLETED'
            job.progress = 100
            job.accuracy = results['accuracy']
            job.f1_score = results['f1_score']
            job.precision_score = results['precision']
            job.recall_score = results['recall']
            job.anomaly_threshold = results['threshold']
            job.model_path = model_rel_path
            job.loss_history = results['loss_history']
            job.graph_metrics = results['graph_metrics']
            job.embeddings_2d = results['embeddings_2d']
            job.save()
            messages.success(
                request,
                f"Training job '{job.job_name}' completed — Accuracy: {job.accuracy}, F1: {job.f1_score}.",
            )
        except Exception as exc:
            job.status = 'FAILED'
            job.progress = 0
            job.save()
            messages.error(request, f"Training failed: {exc}")

    return redirect('training_list')


@login_required
def training_metrics(request, pk):
    if not _is_admin(request.user):
        return redirect('dashboard')

    job = get_object_or_404(TrainingJob.objects.select_related('dataset'), pk=pk)
    return render(request, 'training/metrics_detail.html', {'job': job})