from django import forms
from django.contrib.auth.forms import UserCreationForm
from .models import CustomUser


class OperatorRegisterForm(UserCreationForm):
    email = forms.EmailField(required=True)
    organization = forms.CharField(max_length=100, required=False, initial='GLOBAL_SOC')

    class Meta:
        model = CustomUser
        fields = ('username', 'email', 'organization', 'password1', 'password2')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['username'].help_text = None
        for field in self.fields.values():
            field.widget.attrs['class'] = 'zt-input-dark'