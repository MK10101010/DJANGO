from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('asiatoursagency', '0018_fileintegrityrecord'),
    ]

    operations = [
        migrations.AddField(
            model_name='alert',
            name='analyst_email_sent_at',
            field=models.DateTimeField(blank=True, db_index=True, null=True),
        ),
    ]
