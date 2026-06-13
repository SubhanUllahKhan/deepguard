
import os
import glob
import json
from reportlab.lib.pagesizes import letter, landscape
from reportlab.pdfgen import canvas
from reportlab.lib.utils import ImageReader
from reportlab.lib import colors

def create_pdf_from_screenshots_and_logs(screenshots_dir, logs_file, output_pdf):
    c = canvas.Canvas(output_pdf, pagesize=landscape(letter))
    width, height = landscape(letter)
    
    # Load logs
    logs_data = {}
    if os.path.exists(logs_file):
        try:
            with open(logs_file, 'r') as f:
                logs_data = json.load(f)
        except Exception as e:
            print(f"Error loading logs: {e}")
    else:
        print(f"Logs file not found at {logs_file}")

    # Find all png files
    screenshot_files = glob.glob(os.path.join(screenshots_dir, '**', '*.png'), recursive=True)
    screenshot_files.sort(key=lambda x: os.path.basename(x))

    if not screenshot_files:
        print("No screenshots found in", screenshots_dir)
        return

    print(f"Found {len(screenshot_files)} screenshots. Generating PDF...")

    for image_path in screenshot_files:
        try:
            # Layout: Left side image, Right side logs
            # Page width split: 60% image, 40% logs
            
            margin = 30
            middle_gutter = 20
            
            # Left side (Image)
            # Available width for image
            img_area_width = (width - 2*margin - middle_gutter) * 0.6
            img_area_height = height - 2*margin - 40 # space for title
            
            img = ImageReader(image_path)
            img_width, img_height = img.getSize()
            
            # Scale image
            scale_w = img_area_width / img_width
            scale_h = img_area_height / img_height
            scale = min(scale_w, scale_h)
            
            new_w = img_width * scale
            new_h = img_height * scale
            
            # Draw Image centered in its area
            img_x = margin + (img_area_width - new_w) / 2
            img_y = margin + (img_area_height - new_h) / 2
            
            c.drawImage(image_path, img_x, img_y, width=new_w, height=new_h)
            
            # Title (Filename)
            filename = os.path.basename(image_path)
            test_name_clean = filename.replace('.png', '').replace('_', ' ')
            
            c.setFont("Helvetica-Bold", 14)
            c.drawCentredString(width/2, height - 30, test_name_clean)
            
            # Right side (Logs)
            log_area_x = margin + img_area_width + middle_gutter
            log_area_width = (width - 2*margin - middle_gutter) * 0.4
            log_area_y = height - margin - 50 # Start below title aligned
            
            # Match Logs
            matching_logs = []
            test_key = filename.replace(' (failed)', '').replace('.png', '')
            
            if test_key in logs_data:
                matching_logs = logs_data[test_key]
            else:
                for k in logs_data.keys():
                    if k in test_key or test_key in k:
                        matching_logs = logs_data[k]
                        break
            
            if matching_logs:
                c.setFont("Courier", 8)
                text_y = log_area_y
                line_height = 10
                
                # Extract Description
                description = "No description provided."
                filtered_logs = []
                
                for log in matching_logs:
                    msg = log.get('message', '')
                    name = log.get('name', '')
                    
                    # Parse Description
                    if '__DESCRIPTION__:' in msg:
                        description = msg.replace('__DESCRIPTION__:', '').strip()
                        continue # Don't show this log line
                    
                    # Filter Noisy Logs
                    # Skip 'intercept' and 'as' unless they failed
                    if name in ['intercept', 'as'] and log.get('state') != 'failed':
                        continue
                        
                    # Skip 'wait' if it's just waiting for a route alias (usually noisy)
                    if name == 'wait' and msg.startswith('@') and log.get('state') != 'failed':
                        continue

                    # Skip empty messages if name is generic (unless failed)
                    if not msg and log.get('state') != 'failed' and name not in ['click', 'screenshot']:
                        continue
                        
                    filtered_logs.append(log)

                # Draw Description
                c.setFillColor(colors.darkblue)
                c.setFont("Helvetica-BoldOblique", 9)
                
                # Wrap description
                desc_words = description.split(' ')
                current_line = "Description: "
                for word in desc_words:
                    if c.stringWidth(current_line + word, "Helvetica-BoldOblique", 9) < log_area_width:
                        current_line += word + " "
                    else:
                        c.drawString(log_area_x, text_y, current_line)
                        text_y -= 12
                        current_line = word + " "
                c.drawString(log_area_x, text_y, current_line)
                text_y -= 18 # Gap after description

                c.setFillColor(colors.black)
                c.setFont("Courier", 8)
                c.drawString(log_area_x, text_y, "Test Steps:")
                text_y -= 12
                
                for log in filtered_logs:
                    if text_y < margin:
                        c.drawString(log_area_x, text_y, "... (logs truncated)")
                        break
                        
                    log_name = log.get('name', '')
                    log_msg = log.get('message', '')
                    
                    # Clean up log message for display
                    if log_msg.startswith('{') and len(log_msg) > 50:
                        log_msg = "Object {...}"
                        
                    full_line = f"[{log_name}] {log_msg}"
                    
                    # Wrap checks
                    # Basic char limit based on width (approx 6px per char for size 8 courier)
                    chars_per_line = int(log_area_width / 5)
                    
                    if len(full_line) > chars_per_line:
                         # Split roughly
                         part1 = full_line[:chars_per_line]
                         part2 = "    " + full_line[chars_per_line:]
                         
                         if log.get('state') == 'failed':
                             c.setFillColor(colors.red)
                         else:
                             c.setFillColor(colors.black)
                             
                         c.drawString(log_area_x, text_y, part1)
                         text_y -= line_height
                         if text_y < margin: break
                         c.drawString(log_area_x, text_y, part2[:chars_per_line]) # Truncate 2nd line if super long
                    else:
                        if log.get('state') == 'failed':
                            c.setFillColor(colors.red)
                        else:
                            c.setFillColor(colors.black)
                        c.drawString(log_area_x, text_y, full_line)

                    text_y -= line_height
            else:
                 c.setFont("Helvetica-Oblique", 10)
                 c.setFillColor(colors.gray)
                 c.drawString(log_area_x, log_area_y, "No logs found for this step.")

            c.showPage()
        except Exception as e:
            print(f"Error processing {image_path}: {e}")

    c.save()
    print(f"PDF Report saved to: {output_pdf}")

if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.abspath(__file__))
    screenshots_dir = os.path.join(base_dir, 'screenshots')
    logs_file = os.path.join(base_dir, 'logs', 'test_logs.json')
    output_dir = os.path.join(base_dir, 'downloads')
    
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)
        
    import time
    timestamp = int(time.time())
    output_pdf = os.path.join(output_dir, f'Cypress_Run_Report_{timestamp}.pdf')
    
    create_pdf_from_screenshots_and_logs(screenshots_dir, logs_file, output_pdf)
