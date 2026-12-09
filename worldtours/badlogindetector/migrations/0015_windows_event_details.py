from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('asiatoursagency', '0014_alert_event_id'),
    ]

    operations = [
        migrations.AddField(
            model_name='alert',
            name='event_details',
            field=models.TextField(blank=True),
        ),
        migrations.AddField(
            model_name='hostevent',
            name='event_details',
            field=models.TextField(blank=True),
        ),
    ]
