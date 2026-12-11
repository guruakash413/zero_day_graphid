import os
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from .models import TrafficDataset
from ml_engine.pipeline import inspect_csv_dataset


def _is_admin(user):
    return user.role == 'admin' or user.is_superuser


@login_required
def dataset_list(request):
    if not _is_admin(request.user):
        messages.warning(request, 'Admin clearance required to access Dataset Repository.')
        return redirect('dashboard')

    datasets = TrafficDataset.objects.all()
    return render(request, 'datasets/dataset_list.html', {'datasets': datasets})


@login_required
def upload_dataset(request):
    if not _is_admin(request.user):
        return redirect('dashboard')

    if request.method == 'POST':
        name = request.POST.get('name', '').strip()
        dataset_type = request.POST.get('dataset_type', 'CUSTOM')
        k_neighbors = int(request.POST.get('k_neighbors', 5) or 5)
        csv_file = request.FILES.get('file')

        if not csv_file or not csv_file.name.lower().endswith('.csv'):
            messages.error(request, 'Please upload a valid .csv traffic flow file.')
            return redirect('dataset_list')

        if not name:
            name = os.path.splitext(csv_file.name)[0]

        dataset = TrafficDataset.objects.create(
            name=name,
            dataset_type=dataset_type,
            file=csv_file,
            k_neighbors=k_neighbors,
            uploaded_by=request.user,
            status='READY',
        )

        try:
            meta = inspect_csv_dataset(dataset.file.path)
            dataset.records_count = meta['records']
            dataset.features_count = meta['features']
            dataset.file_size_kb = meta['size_kb']
            dataset.save()
            messages.success(request, f"Dataset '{dataset.name}' registered ({meta['records']} records, {meta['features']} features).")
        except Exception as exc:
            dataset.status = 'ERROR'
            dataset.save()
            messages.error(request, f"Uploaded file could not be parsed: {exc}")

    return redirect('dataset_list')


@login_required
def configure_dataset(request, pk):
    if not _is_admin(request.user):
        return redirect('dashboard')

    dataset = get_object_or_404(TrafficDataset, pk=pk)
    if request.method == 'POST':
        dataset.name = request.POST.get('name', dataset.name).strip() or dataset.name
        dataset.dataset_type = request.POST.get('dataset_type', dataset.dataset_type)
        dataset.k_neighbors = max(2, min(25, int(request.POST.get('k_neighbors', dataset.k_neighbors) or 5)))
        dataset.save()
        messages.success(request, f"Updated graph extraction config for '{dataset.name}'.")

    return redirect('dataset_list')


@login_required
def delete_dataset(request, pk):
    if not _is_admin(request.user):
        return redirect('dashboard')

    dataset = get_object_or_404(TrafficDataset, pk=pk)
    if request.method == 'POST':
        name = dataset.name
        if dataset.file and os.path.isfile(dataset.file.path):
            os.remove(dataset.file.path)
        dataset.delete()
        messages.success(request, f"Deleted dataset '{name}' from repository.")

    return redirect('dataset_list')