from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('asiatoursagency', '0007_alert_event_time_alert_source_alert_source_event_id_and_more'),
    ]

    operations = [
        migrations.AddField(
            model_name='alert',
            name='deleted_at',
            field=models.DateTimeField(blank=True, db_index=True, null=True),
        ),
    ]
