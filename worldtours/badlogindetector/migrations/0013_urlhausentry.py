from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('asiatoursagency', '0012_securityactivity'),
    ]

    operations = [
        migrations.CreateModel(
            name='URLhausEntry',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('urlhaus_id', models.CharField(max_length=32, unique=True)),
                ('date_added', models.DateTimeField(blank=True, db_index=True, null=True)),
                ('url', models.TextField()),
                ('url_status', models.CharField(blank=True, max_length=32)),
                ('threat', models.CharField(blank=True, max_length=128)),
                ('tags', models.TextField(blank=True)),
            ],
            options={
                'ordering': ('-date_added', '-pk'),
            },
        ),
    ]
