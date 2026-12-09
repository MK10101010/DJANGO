from django.db import migrations, models
import django.utils.timezone


class Migration(migrations.Migration):

    dependencies = [
        ('asiatoursagency', '0011_networkflow'),
    ]

    operations = [
        migrations.CreateModel(
            name='SecurityActivity',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('activity_type', models.CharField(db_index=True, max_length=32)),
                ('summary', models.TextField()),
                ('object_id', models.CharField(blank=True, max_length=128)),
                ('occurred_at', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
            ],
            options={
                'ordering': ('-occurred_at', '-pk'),
            },
        ),
    ]
