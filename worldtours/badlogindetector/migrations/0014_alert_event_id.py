from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('asiatoursagency', '0013_urlhausentry'),
    ]

    operations = [
        migrations.AddField(
            model_name='alert',
            name='event_id',
            field=models.CharField(blank=True, default='', max_length=32, verbose_name='Event Tag'),
        ),
    ]
