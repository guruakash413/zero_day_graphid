from django.shortcuts import render
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required

User = get_user_model()


@login_required
def dashboard_home(request):
    context = {
        'operator_count': User.objects.count(),
        'db_engine': 'MySQL 8.0 (zeroday_graphids)',
    }
    return render(request, 'dashboard/home.html', context)