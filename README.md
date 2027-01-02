# TrackFit: Job Application Tracker with Resume Match
Track job applications and see which keywords your resume is missing for each job.

**Features:** sign up and log in, PDF resume upload, add/update/delete applications, match score, missing keywords, interview-rate dashboard.
**Tech:** React, FastAPI, SQLite, REST API.

## Run
    pip install -r requirements.txt
    uvicorn main:app --reload
Open http://127.0.0.1:8000 (internet needed to load React).

**Match score:** the share of known skill keywords in the job description that also appear in the resume.
