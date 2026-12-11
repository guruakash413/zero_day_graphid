import os
import json
from django.conf import settings
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from datasets.models import TrafficDataset
from training.models import TrainingJob
from detection.models import TrafficScan
from ml_engine.pipeline import get_dataset_topology, compute_latent_projection


def _is_admin(user):
    return user.role == 'admin' or user.is_superuser


@login_required
def dashboard_home(request):
    if _is_admin(request.user):
        datasets_count = TrafficDataset.objects.count()
        jobs = TrainingJob.objects.all()
        completed_jobs = jobs.filter(status='COMPLETED')
        recent_completed = list(completed_jobs[:5])[::-1]

        peak_acc = completed_jobs.order_by('-accuracy').first()
        peak_accuracy_str = f"{round(peak_acc.accuracy * 100, 1)}%" if peak_acc else "0.0%"

        labels = [j.job_name for j in recent_completed] or ['No Models Yet']
        accuracies = [j.accuracy for j in recent_completed] or [0]
        f1_scores = [j.f1_score for j in recent_completed] or [0]

        all_scans = TrafficScan.objects.all()
        malicious_count = all_scans.filter(overall_verdict='MALICIOUS').count()
        normal_count = all_scans.filter(overall_verdict='NORMAL').count()

        context = {
            'active_datasets': datasets_count,
            'training_jobs': jobs.count(),
            'completed_models': completed_jobs.count(),
            'peak_accuracy': peak_accuracy_str,
            'traffic_scans': all_scans.count(),
            'chart_labels': json.dumps(labels),
            'chart_accuracy': json.dumps(accuracies),
            'chart_f1': json.dumps(f1_scores),
            'malicious_count': malicious_count if (malicious_count or normal_count) else 1,
            'normal_count': normal_count if (malicious_count or normal_count) else 1,
        }
        return render(request, 'dashboard/admin_dashboard.html', context)

    # Operator (Standard User) Live Telemetry
    user_scans = TrafficScan.objects.filter(uploaded_by=request.user)
    mal_verdicts = user_scans.filter(overall_verdict='MALICIOUS').count()
    clean_count = user_scans.filter(overall_verdict='NORMAL').count()

    if mal_verdicts >= 2:
        threat_level = 'CRITICAL ALERT'
    elif mal_verdicts == 1:
        threat_level = 'WARNING ALERT'
    else:
        threat_level = 'NOMINAL'

    recent_rows = [
        {
            'id': s.id,
            'filename': s.filename,
            'verdict': 'MALICIOUS DETECTED' if s.overall_verdict == 'MALICIOUS' else 'CLEAN FLOW',
            'is_malicious': s.overall_verdict == 'MALICIOUS',
            'chunks': f"{s.malicious_chunks} / {s.total_chunks}",
            'date': s.analyzed_at.strftime('%d %b %Y %H:%M'),
        }
        for s in user_scans[:5]
    ]

    context = {
        'my_scans': user_scans.count(),
        'malicious_verdicts': mal_verdicts,
        'clean_datasets': clean_count,
        'threat_level': threat_level,
        'recent_scans': recent_rows,
    }
    return render(request, 'dashboard/user_dashboard.html', context)


@login_required
def graph_explorer(request):
    if not _is_admin(request.user):
        messages.warning(request, 'Admin clearance required for Graph Intelligence Explorer.')
        return redirect('dashboard')

    datasets = TrafficDataset.objects.filter(status='READY')
    selected_id = request.GET.get('dataset')
    selected_ds = datasets.filter(id=selected_id).first() if selected_id else datasets.first()

    graph_data = {
        'density': 0.0,
        'avg_clustering': 0.0,
        'shortest_path_mean': 0.0,
        'total_nodes': 0,
        'total_edges': 0,
        'edges': [],
        'node_degrees': [],
        'node_clustering': [],
        'node_scores': [],
        'node_statuses': [],
    }

    if selected_ds and os.path.isfile(selected_ds.file.path):
        latest_job = TrainingJob.objects.filter(dataset=selected_ds, status='COMPLETED').first()
        model_abs = os.path.join(settings.MEDIA_ROOT, latest_job.model_path) if (latest_job and latest_job.model_path) else None
        try:
            graph_data = get_dataset_topology(selected_ds.file.path, k_neighbors=selected_ds.k_neighbors, model_path=model_abs)
        except Exception as exc:
            messages.error(request, f"Could not generate topology graph: {exc}")

    context = {
        'datasets': datasets,
        'selected_ds': selected_ds,
        'graph_data': graph_data,
        'graph_json': json.dumps(graph_data),
    }
    return render(request, 'dashboard/graph_explorer.html', context)


@login_required
def gnn_embeddings(request):
    if not _is_admin(request.user):
        messages.warning(request, 'Admin clearance required for GNN Latent Space Embeddings.')
        return redirect('dashboard')

    completed_jobs = TrainingJob.objects.select_related('dataset').filter(status='COMPLETED')
    job_id = request.GET.get('job')
    algorithm = request.GET.get('algo', 'tsne')
    if algorithm not in ('tsne', 'pca'):
        algorithm = 'tsne'

    selected_job = completed_jobs.filter(id=job_id).first() if job_id else completed_jobs.first()
    points = []

    if selected_job:
        model_abs = os.path.join(settings.MEDIA_ROOT, selected_job.model_path) if selected_job.model_path else ''
        if algorithm == 'pca' and selected_job.embeddings_2d:
            points = [
                {
                    'id': idx + 1,
                    'x': p['x'],
                    'y': p['y'],
                    'anomaly': p['anomaly'],
                    'score': p['score'],
                    'vector': p.get('vector', []),
                }
                for idx, p in enumerate(selected_job.embeddings_2d)
            ]
        elif selected_job.dataset and os.path.isfile(selected_job.dataset.file.path) and os.path.isfile(model_abs):
            try:
                points = compute_latent_projection(selected_job.dataset.file.path, model_abs, algorithm=algorithm)
            except Exception:
                points = selected_job.embeddings_2d or []
        else:
            points = selected_job.embeddings_2d or []

    context = {
        'jobs': completed_jobs,
        'selected_job': selected_job,
        'algorithm': algorithm,
        'axis_prefix': 't-SNE' if algorithm == 'tsne' else 'PCA',
        'points_json': json.dumps(points),
    }
    return render(request, 'dashboard/embeddings.html', context)